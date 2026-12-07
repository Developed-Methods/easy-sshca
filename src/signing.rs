//! SSH keys and user certificate issuance.
//!
//! Two key algorithms are supported, for both zone CA keys and user keys:
//!
//! - `ssh-ed25519`
//! - `ssh-mldsa44-ed25519`, the ML-DSA-44 and Ed25519 composite from
//!   draft-miller-sshm-mldsa44-ed25519-composite-sigs, as implemented by
//!   OpenSSH 10.6. Its certificate type is `ssh-mldsa44-ed25519-cert`.
//!
//! Keys, signatures and certificates are encoded here rather than through
//! `ssh-key`, which cannot represent algorithm names without an `@domain`
//! suffix.

use crate::error::{Error, Result};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ed25519_dalek::Signer as _;
use ml_dsa::{Keypair as _, MlDsa44};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use std::{fmt, str::FromStr};
use zeroize::{Zeroize, Zeroizing};

const MAX_KEY_PEM_BYTES: usize = 8192;
const MAX_PUBLIC_KEY_BYTES: usize = 8192;
/// Backdate certificates to tolerate clock skew between the CA and hosts.
const VALIDITY_SKEW_SECS: u64 = 300;
const EXTENSIONS: [&str; 5] = [
    "permit-pty",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-X11-forwarding",
    "permit-user-rc",
];
const SSH_CERT_TYPE_USER: u32 = 1;

const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const PEM_LINE_WIDTH: usize = 70;
const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const UNENCRYPTED_BLOCK_SIZE: usize = 8;

const ED25519_KEY_BYTES: usize = 32;
const ED25519_SIG_BYTES: usize = 64;
const MLDSA44_PUBLIC_BYTES: usize = 1312;
const MLDSA44_SIG_BYTES: usize = 2420;
const MLDSA44_SEED_BYTES: usize = 32;
const COMPOSITE_PUBLIC_BYTES: usize = MLDSA44_PUBLIC_BYTES + ED25519_KEY_BYTES;
const COMPOSITE_SECRET_BYTES: usize = MLDSA44_SEED_BYTES + ED25519_KEY_BYTES;
const COMPOSITE_SIG_BYTES: usize = MLDSA44_SIG_BYTES + ED25519_SIG_BYTES;
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

/// A supported SSH key algorithm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum Algorithm {
    #[default]
    #[value(name = "ed25519")]
    Ed25519,
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
}

impl Algorithm {
    /// The short name used on the command line and in the API.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::MlDsa44Ed25519 => "mldsa44-ed25519",
        }
    }

    /// The SSH key type and signature algorithm name.
    pub fn ssh_name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ssh-ed25519",
            Algorithm::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    /// The OpenSSH certificate type for a key of this algorithm.
    pub fn certificate_type(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ssh-ed25519-cert-v01@openssh.com",
            Algorithm::MlDsa44Ed25519 => "ssh-mldsa44-ed25519-cert",
        }
    }

    /// The default private key file name in `~/.ssh`.
    pub fn default_file_name(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "id_ed25519",
            Algorithm::MlDsa44Ed25519 => "id_mldsa44_ed25519",
        }
    }

    fn public_key_bytes(self) -> usize {
        match self {
            Algorithm::Ed25519 => ED25519_KEY_BYTES,
            Algorithm::MlDsa44Ed25519 => COMPOSITE_PUBLIC_BYTES,
        }
    }

    fn from_ssh_name(name: &[u8]) -> Result<Self> {
        match name {
            b"ssh-ed25519" => Ok(Algorithm::Ed25519),
            b"ssh-mldsa44-ed25519" => Ok(Algorithm::MlDsa44Ed25519),
            _ => Err(Error::input(
                "only ed25519 and mldsa44-ed25519 keys are supported",
            )),
        }
    }

    /// The algorithm of an OpenSSH public key line, for display.
    pub fn of_public_key(line: &str) -> Option<Self> {
        Self::from_ssh_name(line.split_whitespace().next()?.as_bytes()).ok()
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    /// Parse an API algorithm name; the empty string selects the default.
    fn from_str(name: &str) -> Result<Self> {
        match name {
            "" | "ed25519" => Ok(Algorithm::Ed25519),
            "mldsa44-ed25519" => Ok(Algorithm::MlDsa44Ed25519),
            _ => Err(Error::input(
                "unknown key algorithm; use ed25519 or mldsa44-ed25519",
            )),
        }
    }
}

/// An SSH public key: its algorithm and raw key bytes. Equality ignores the
/// comment.
#[derive(Clone)]
pub struct PublicKey {
    algorithm: Algorithm,
    key: Vec<u8>,
    comment: String,
}

impl PublicKey {
    /// Parse an OpenSSH public key line: `type base64 [comment]`.
    pub fn from_openssh(line: &str) -> Result<Self> {
        if line.len() > MAX_PUBLIC_KEY_BYTES {
            return Err(Error::input("public key exceeds 8192 bytes"));
        }
        let mut fields = line.trim().splitn(3, [' ', '\t']);
        let name = fields.next().unwrap_or_default();
        let algorithm = Algorithm::from_ssh_name(name.as_bytes())?;
        let blob = fields
            .next()
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .ok_or_else(|| Error::input("invalid OpenSSH public key"))?;
        let comment = fields.next().unwrap_or_default().trim().to_owned();
        let key = Self::from_blob(&blob)?;
        if key.algorithm != algorithm {
            return Err(Error::input("public key type does not match its contents"));
        }
        Ok(Self { comment, ..key })
    }

    /// Parse the SSH wire encoding of a public key.
    fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(blob);
        let key = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(key)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let algorithm = Algorithm::from_ssh_name(reader.string()?)?;
        let key = reader.string()?;
        if key.len() != algorithm.public_key_bytes() {
            return Err(Error::input("invalid public key length"));
        }
        Ok(Self {
            algorithm,
            key: key.to_vec(),
            comment: String::new(),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The SSH wire encoding: `string type, string key`.
    pub fn to_blob(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        writer.string(self.algorithm.ssh_name().as_bytes());
        writer.string(&self.key);
        writer.0.to_vec()
    }

    /// The OpenSSH public key line, with the comment if there is one.
    pub fn to_openssh(&self) -> Result<String> {
        let mut line = format!(
            "{} {}",
            self.algorithm.ssh_name(),
            STANDARD.encode(self.to_blob())
        );
        if !self.comment.is_empty() {
            line.push(' ');
            line.push_str(&self.comment);
        }
        Ok(line)
    }

    /// The OpenSSH SHA-256 fingerprint, `SHA256:` followed by unpadded base64.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(self.to_blob()))
        )
    }

    /// Verify an SSH signature blob over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let invalid = || Error::input("invalid signature");
        let mut reader = Reader::new(signature);
        if Algorithm::from_ssh_name(reader.string()?)? != self.algorithm {
            return Err(invalid());
        }
        let signature = reader.string()?;
        reader.finish()?;
        match self.algorithm {
            Algorithm::Ed25519 => verify_ed25519(&self.key, message, signature),
            Algorithm::MlDsa44Ed25519 => {
                if signature.len() != COMPOSITE_SIG_BYTES {
                    return Err(invalid());
                }
                let (mldsa_key, ed25519_key) = self.key.split_at(MLDSA44_PUBLIC_BYTES);
                let (mldsa_sig, ed25519_sig) = signature.split_at(MLDSA44_SIG_BYTES);
                let m_prime = composite_message(message);
                let encoded = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(mldsa_key)
                    .map_err(|_| invalid())?;
                let verifying = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded);
                let sig =
                    ml_dsa::Signature::<MlDsa44>::try_from(mldsa_sig).map_err(|_| invalid())?;
                if !verifying.verify_with_context(&m_prime, COMPOSITE_LABEL, &sig) {
                    return Err(invalid());
                }
                verify_ed25519(ed25519_key, &m_prime, ed25519_sig)
            }
        }
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.key == other.key
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} {})", self.algorithm, self.fingerprint())
    }
}

fn verify_ed25519(key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let invalid = || Error::input("invalid signature");
    let key: &[u8; ED25519_KEY_BYTES] = key.try_into().map_err(|_| invalid())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| invalid())?;
    let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| invalid())?;
    key.verify_strict(message, &signature)
        .map_err(|_| invalid())
}

/// The composite message M' that both component algorithms sign:
/// `Prefix || Label || len(ctx) || ctx || SHA512(M)` with an empty context.
fn composite_message(message: &[u8]) -> Vec<u8> {
    let mut m_prime = Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 65);
    m_prime.extend_from_slice(COMPOSITE_PREFIX);
    m_prime.extend_from_slice(COMPOSITE_LABEL);
    m_prime.push(0);
    m_prime.extend_from_slice(&Sha512::digest(message));
    m_prime
}

enum Secret {
    Ed25519(ed25519_dalek::SigningKey),
    MlDsa44Ed25519 {
        mldsa: Box<ml_dsa::SigningKey<MlDsa44>>,
        ed25519: ed25519_dalek::SigningKey,
    },
}

/// A private key with its public half.
pub struct KeyPair {
    secret: Secret,
    public: PublicKey,
}

impl KeyPair {
    /// Generate a new key pair.
    pub fn generate(algorithm: Algorithm, comment: &str) -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; COMPOSITE_SECRET_BYTES]);
        OsRng
            .try_fill_bytes(&mut *seeds)
            .map_err(|_| Error::internal())?;
        let secret = match algorithm {
            Algorithm::Ed25519 => &seeds[..ED25519_KEY_BYTES],
            Algorithm::MlDsa44Ed25519 => &seeds[..],
        };
        let mut key = Self::from_secret(algorithm, secret)?;
        key.set_comment(comment);
        Ok(key)
    }

    /// Build a key pair from the OpenSSH private key material: the Ed25519
    /// seed, or the ML-DSA-44 seed followed by the Ed25519 seed.
    fn from_secret(algorithm: Algorithm, secret: &[u8]) -> Result<Self> {
        let ed25519_key = |seed: &[u8]| -> Result<ed25519_dalek::SigningKey> {
            let mut seed: [u8; ED25519_KEY_BYTES] =
                seed.try_into().map_err(|_| Error::internal())?;
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            seed.zeroize();
            Ok(key)
        };
        let (secret, key) = match algorithm {
            Algorithm::Ed25519 => {
                let ed25519 = ed25519_key(secret)?;
                let key = ed25519.verifying_key().to_bytes().to_vec();
                (Secret::Ed25519(ed25519), key)
            }
            Algorithm::MlDsa44Ed25519 => {
                if secret.len() != COMPOSITE_SECRET_BYTES {
                    return Err(Error::internal());
                }
                let (mldsa_seed, ed25519_seed) = secret.split_at(MLDSA44_SEED_BYTES);
                let mut seed = ml_dsa::B32::try_from(mldsa_seed).map_err(|_| Error::internal())?;
                let mldsa = Box::new(ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed));
                seed.zeroize();
                let ed25519 = ed25519_key(ed25519_seed)?;
                let mut key = mldsa.verifying_key().encode().to_vec();
                key.extend_from_slice(&ed25519.verifying_key().to_bytes());
                (Secret::MlDsa44Ed25519 { mldsa, ed25519 }, key)
            }
        };
        Ok(Self {
            secret,
            public: PublicKey {
                algorithm,
                key,
                comment: String::new(),
            },
        })
    }

    /// Parse an unencrypted OpenSSH private key.
    pub fn from_openssh(pem: &str) -> Result<Self> {
        let invalid = || {
            Error::input(
                "invalid OpenSSH private key; provide an unencrypted ed25519 or mldsa44-ed25519 private key",
            )
        };
        if pem.len() > MAX_KEY_PEM_BYTES {
            return Err(Error::input("private key input exceeds 8192 bytes"));
        }
        let body = pem
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|rest| rest.strip_suffix(PEM_END))
            .ok_or_else(invalid)?;
        // Sized up front so the buffer of key material never reallocates.
        let mut encoded = Zeroizing::new(String::with_capacity(body.len()));
        encoded.extend(body.chars().filter(|c| !c.is_ascii_whitespace()));
        let data = Zeroizing::new(STANDARD.decode(&*encoded).map_err(|_| invalid())?);
        let mut reader = Reader::new(&data);
        if reader.bytes(AUTH_MAGIC.len()).map_err(|_| invalid())? != AUTH_MAGIC {
            return Err(invalid());
        }
        let cipher = reader.string().map_err(|_| invalid())?;
        let kdf = reader.string().map_err(|_| invalid())?;
        let kdf_options = reader.string().map_err(|_| invalid())?;
        if cipher != b"none" || kdf != b"none" || !kdf_options.is_empty() {
            return Err(Error::input(
                "encrypted private keys are not supported; provide an unencrypted private key",
            ));
        }
        if reader.u32().map_err(|_| invalid())? != 1 {
            return Err(Error::input(
                "private key files must contain exactly one key",
            ));
        }
        let public = PublicKey::from_blob(reader.string().map_err(|_| invalid())?)?;
        let private = reader.string().map_err(|_| invalid())?;
        reader.finish().map_err(|_| invalid())?;

        let mut reader = Reader::new(private);
        if !private.len().is_multiple_of(UNENCRYPTED_BLOCK_SIZE)
            || reader.u32().map_err(|_| invalid())? != reader.u32().map_err(|_| invalid())?
        {
            return Err(invalid());
        }
        let inner = PublicKey::read(&mut reader)?;
        let secret = reader.string().map_err(|_| invalid())?;
        let comment = reader.string().map_err(|_| invalid())?;
        let padding = reader.rest();
        if padding
            .iter()
            .enumerate()
            .any(|(index, &byte)| usize::from(byte) != index + 1)
            || padding.len() >= UNENCRYPTED_BLOCK_SIZE
        {
            return Err(invalid());
        }
        let secret = match public.algorithm {
            // OpenSSH stores the Ed25519 seed followed by the public key.
            Algorithm::Ed25519
                if secret.len() == 2 * ED25519_KEY_BYTES
                    && secret[ED25519_KEY_BYTES..] == public.key[..] =>
            {
                &secret[..ED25519_KEY_BYTES]
            }
            Algorithm::MlDsa44Ed25519 if secret.len() == COMPOSITE_SECRET_BYTES => secret,
            _ => return Err(invalid()),
        };
        let mut key = Self::from_secret(public.algorithm, secret)?;
        if inner != public || key.public != public {
            return Err(Error::input("private key does not match its public key"));
        }
        key.public.comment = std::str::from_utf8(comment)
            .map_err(|_| invalid())?
            .to_owned();
        Ok(key)
    }

    /// Serialize as an unencrypted OpenSSH private key.
    pub fn to_openssh(&self) -> Result<Zeroizing<String>> {
        let mut secret = Zeroizing::new(Vec::with_capacity(COMPOSITE_SECRET_BYTES));
        match &self.secret {
            Secret::Ed25519(key) => {
                secret.extend_from_slice(key.as_bytes());
                secret.extend_from_slice(&self.public.key);
            }
            Secret::MlDsa44Ed25519 { mldsa, ed25519 } => {
                secret.extend_from_slice(mldsa.as_seed());
                secret.extend_from_slice(ed25519.as_bytes());
            }
        }
        let mut check = [0u8; 4];
        OsRng
            .try_fill_bytes(&mut check)
            .map_err(|_| Error::internal())?;
        let capacity = 64 + self.public.key.len() + secret.len() + self.public.comment.len();
        let mut private = Writer::with_capacity(capacity);
        private.bytes(&check);
        private.bytes(&check);
        private.string(self.public.algorithm.ssh_name().as_bytes());
        private.string(&self.public.key);
        private.string(&secret);
        private.string(self.public.comment.as_bytes());
        let mut pad = 1u8;
        while !private.0.len().is_multiple_of(UNENCRYPTED_BLOCK_SIZE) {
            private.0.push(pad);
            pad += 1;
        }
        let private = private.0;

        let mut file = Writer::with_capacity(128 + 2 * self.public.key.len() + private.len());
        file.bytes(AUTH_MAGIC);
        file.string(b"none");
        file.string(b"none");
        file.string(b"");
        file.u32(1);
        file.string(&self.public.to_blob());
        file.string(&private);
        let file = file.0;
        let encoded = Zeroizing::new(STANDARD.encode(&*file));

        let mut pem = Zeroizing::new(String::with_capacity(encoded.len() * 72 / 70 + 80));
        pem.push_str(PEM_BEGIN);
        pem.push('\n');
        for line in encoded.as_bytes().chunks(PEM_LINE_WIDTH) {
            pem.push_str(std::str::from_utf8(line).map_err(|_| Error::internal())?);
            pem.push('\n');
        }
        pem.push_str(PEM_END);
        pem.push('\n');
        Ok(pem)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm
    }

    pub fn comment(&self) -> &str {
        &self.public.comment
    }

    pub fn set_comment(&mut self, comment: &str) {
        comment.clone_into(&mut self.public.comment);
    }

    /// Produce an SSH signature blob: `string algorithm, string signature`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = Zeroizing::new(Vec::with_capacity(COMPOSITE_SIG_BYTES));
        match &self.secret {
            Secret::Ed25519(key) => {
                signature.extend_from_slice(&key.sign(message).to_bytes());
            }
            Secret::MlDsa44Ed25519 { mldsa, ed25519 } => {
                let m_prime = composite_message(message);
                let mut rnd = ml_dsa::B32::default();
                OsRng
                    .try_fill_bytes(&mut rnd[..])
                    .map_err(|_| Error::internal())?;
                // ML-DSA.Sign (FIPS 204 Algorithm 2) with the label as the
                // context: M' is prefixed with 0, len(ctx) and ctx.
                let context_length =
                    u8::try_from(COMPOSITE_LABEL.len()).map_err(|_| Error::internal())?;
                let mldsa_signature = mldsa
                    .expanded_key()
                    .sign_internal(&[&[0, context_length], COMPOSITE_LABEL, &m_prime], &rnd);
                rnd.zeroize();
                signature.extend_from_slice(&mldsa_signature.encode());
                signature.extend_from_slice(&ed25519.sign(&m_prime).to_bytes());
            }
        }
        let mut blob = Writer::default();
        blob.string(self.public.algorithm.ssh_name().as_bytes());
        blob.string(&signature);
        Ok(blob.0.to_vec())
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair({:?})", self.public)
    }
}

/// Generate a new Ed25519 key pair.
pub fn generate(comment: &str) -> Result<KeyPair> {
    KeyPair::generate(Algorithm::Ed25519, comment)
}

/// Parse an unencrypted OpenSSH private key for use as a zone CA.
pub fn import(pem: &str) -> Result<KeyPair> {
    KeyPair::from_openssh(pem)
}

/// Inputs for one user certificate.
pub struct CertificateRequest<'a> {
    /// The OpenSSH public key to certify.
    pub public_key: &'a str,
    /// The single principal the certificate is valid for.
    pub principal: &'a str,
    pub serial: u64,
    /// Request UUID, recorded in the certificate key id for tracing.
    pub request_id: &'a str,
    pub now: u64,
    pub duration: u64,
}

/// Issue an OpenSSH user certificate signed by `ca`.
pub fn sign(ca: &KeyPair, request: &CertificateRequest<'_>) -> Result<String> {
    let key = PublicKey::from_openssh(request.public_key)?;
    let valid_after = request.now.saturating_sub(VALIDITY_SKEW_SECS);
    let valid_before = request
        .now
        .checked_add(request.duration)
        .ok_or_else(|| Error::input("duration overflow"))?;
    let mut nonce = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::internal())?;
    let certificate_type = key.algorithm.certificate_type();

    let mut principals = Writer::default();
    principals.string(request.principal.as_bytes());
    let mut extensions = EXTENSIONS;
    extensions.sort_unstable();
    let mut encoded_extensions = Writer::default();
    for extension in extensions {
        encoded_extensions.string(extension.as_bytes());
        encoded_extensions.string(b"");
    }

    let mut certificate = Writer::default();
    certificate.string(certificate_type.as_bytes());
    certificate.string(&nonce);
    certificate.string(&key.key);
    certificate.u64(request.serial);
    certificate.u32(SSH_CERT_TYPE_USER);
    certificate.string(format!("{}:{}", request.principal, request.request_id).as_bytes());
    certificate.string(&principals.0);
    certificate.u64(valid_after);
    certificate.u64(valid_before);
    certificate.string(b"");
    certificate.string(&encoded_extensions.0);
    certificate.string(b"");
    certificate.string(&ca.public.to_blob());
    let signature = ca.sign(&certificate.0)?;
    certificate.string(&signature);
    Ok(format!(
        "{certificate_type} {}",
        STANDARD.encode(&certificate.0)
    ))
}

/// Verify a certificate produced by [`sign`] against a CA public key and
/// return the certified public key.
pub fn verify_certificate(ca: &PublicKey, certificate: &str) -> Result<PublicKey> {
    let invalid = || Error::input("invalid certificate");
    let mut fields = certificate.split_whitespace();
    let certificate_type = fields.next().ok_or_else(invalid)?;
    let blob = STANDARD
        .decode(fields.next().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let mut reader = Reader::new(&blob);
    let algorithm = match reader.string()? {
        name if name == certificate_type.as_bytes() => {
            [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519]
                .into_iter()
                .find(|algorithm| algorithm.certificate_type().as_bytes() == name)
                .ok_or_else(invalid)?
        }
        _ => return Err(invalid()),
    };
    reader.string()?;
    let key = reader.string()?;
    if key.len() != algorithm.public_key_bytes() {
        return Err(invalid());
    }
    let key = PublicKey {
        algorithm,
        key: key.to_vec(),
        comment: String::new(),
    };
    // serial, type, key id, principals, validity, options, extensions, reserved
    reader.u64()?;
    reader.u32()?;
    reader.string()?;
    reader.string()?;
    reader.u64()?;
    reader.u64()?;
    for _ in 0..3 {
        reader.string()?;
    }
    if PublicKey::from_blob(reader.string()?)? != *ca {
        return Err(invalid());
    }
    let signed = blob.len() - reader.remaining();
    let signature = reader.string()?;
    reader.finish()?;
    ca.verify(&blob[..signed], signature)?;
    Ok(key)
}

/// A cursor over SSH wire-format data.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.0.len() < len {
            return Err(Error::input("truncated SSH data"));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_be_bytes(
            bytes.try_into().map_err(|_| Error::internal())?,
        ))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes = self.bytes(8)?;
        Ok(u64::from_be_bytes(
            bytes.try_into().map_err(|_| Error::internal())?,
        ))
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| Error::internal())?;
        self.bytes(len)
    }

    fn remaining(&self) -> usize {
        self.0.len()
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::input("unexpected trailing SSH data"))
        }
    }
}

/// A builder for SSH wire-format data. The buffer is zeroized on drop, and
/// writers that hold key material are sized up front so the buffer never
/// reallocates and leaves copies behind.
#[derive(Default)]
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn u32(&mut self, value: u32) {
        self.bytes(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_be_bytes());
    }

    fn string(&mut self, bytes: &[u8]) {
        // Every SSH field written here is far below 4 GiB.
        self.u32(bytes.len() as u32);
        self.bytes(bytes);
    }
}
