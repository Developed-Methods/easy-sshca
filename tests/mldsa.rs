//! mldsa44-ed25519 and mldsa87-p384 keys, certificates and zone CA migration.
//!
//! The OpenSSH interoperability checks need an `ssh-keygen` that supports a
//! composite algorithm: OpenSSH 10.6 or later for mldsa44-ed25519, and the
//! development tree after 10.6 for mldsa87-p384. They use `EASY_SSHCA_OPENSSH_DIR` when it is set, otherwise the
//! `ssh-keygen` on `PATH`, and are skipped when neither supports the
//! algorithm.

use base64::{Engine, engine::general_purpose::STANDARD};
use easy_sshca::protocol::{Command, Operation, Reply};
use easy_sshca::signing::{self, Algorithm, CertificateRequest, KeyPair, PublicKey};
use easy_sshca::{auth, storage::Database};
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use tonic::Code;

fn cmd() -> Command {
    Command {
        request_id: auth::new_id(),
        ..Default::default()
    }
}

/// An `ssh-keygen` that supports at least one composite algorithm, with the
/// algorithms its OpenSSH supports, if one is available.
fn ssh_keygen() -> Option<(PathBuf, Vec<Algorithm>)> {
    let program = std::env::var_os("EASY_SSHCA_OPENSSH_DIR")
        .map(|dir| Path::new(&dir).join("ssh-keygen"))
        .unwrap_or_else(|| PathBuf::from("ssh-keygen"));
    let ssh = program.with_file_name("ssh");
    let output = Process::new(&ssh).args(["-Q", "key"]).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let supported: Vec<Algorithm> = Algorithm::ALL
        .into_iter()
        .filter(|algorithm| stdout.lines().any(|line| line == algorithm.ssh_name()))
        .collect();
    for algorithm in Algorithm::ALL {
        if !supported.contains(&algorithm) {
            eprintln!("skipping OpenSSH interoperability checks for {algorithm}");
        }
    }
    supported
        .iter()
        .any(|&algorithm| algorithm != Algorithm::Ed25519)
        .then_some((program, supported))
}

fn certificate(ca: &KeyPair, user: &KeyPair) -> String {
    signing::sign(
        ca,
        &CertificateRequest {
            public_key: &user.public_key().to_openssh().unwrap(),
            principal: "alice",
            serial: 7,
            request_id: &auth::new_id(),
            now: auth::now(),
            duration: 600,
        },
    )
    .unwrap()
}

#[test]
fn keys_round_trip_and_sign() {
    for algorithm in Algorithm::ALL {
        let key = KeyPair::generate(algorithm, "round trip").unwrap();
        let pem = key.to_openssh().unwrap();
        let parsed = KeyPair::from_openssh(&pem).unwrap();
        assert_eq!(parsed.public_key(), key.public_key());
        assert_eq!(parsed.comment(), "round trip");
        assert_eq!(parsed.algorithm(), algorithm);
        let crlf = KeyPair::from_openssh(&pem.replace('\n', "\r\n")).unwrap();
        assert_eq!(crlf.public_key(), key.public_key());

        let line = key.public_key().to_openssh().unwrap();
        assert!(line.starts_with(algorithm.ssh_name()));
        assert_eq!(&PublicKey::from_openssh(&line).unwrap(), key.public_key());

        let signature = parsed.sign(b"message").unwrap();
        key.public_key().verify(b"message", &signature).unwrap();
        assert!(key.public_key().verify(b"other", &signature).is_err());
        let mut tampered = signature.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(key.public_key().verify(b"message", &tampered).is_err());
    }
}

#[test]
fn composite_signatures_require_both_components() {
    let key = KeyPair::generate(Algorithm::MlDsa44Ed25519, "").unwrap();
    let signature = key.sign(b"message").unwrap();
    // string "ssh-mldsa44-ed25519" (4 + 19) then string signature (4 + 2484).
    assert_eq!(signature.len(), 4 + 19 + 4 + 2420 + 64);
    for offset in [4 + 19 + 4, signature.len() - 1] {
        let mut tampered = signature.clone();
        tampered[offset] ^= 1;
        assert!(key.public_key().verify(b"message", &tampered).is_err());
    }
}

/// Split an ssh-mldsa87-p384 signature blob into its ML-DSA-87 signature and
/// the ECDSA r and s mpint bodies.
fn mldsa87_p384_parts(blob: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let string = |data: &[u8], at: usize| {
        let len = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        (data[at + 4..at + 4 + len].to_vec(), at + 4 + len)
    };
    let (name, at) = string(blob, 0);
    assert_eq!(name, b"ssh-mldsa87-p384");
    let (signature, end) = string(blob, at);
    assert_eq!(end, blob.len());
    let mldsa = signature[..4627].to_vec();
    let (r, at) = string(&signature, 4627);
    let (s, end) = string(&signature, at);
    assert_eq!(end, signature.len());
    (mldsa, r, s)
}

fn mldsa87_p384_blob(mldsa: &[u8], r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut signature = mldsa.to_vec();
    for value in [r, s] {
        signature.extend_from_slice(&(value.len() as u32).to_be_bytes());
        signature.extend_from_slice(value);
    }
    let mut blob = Vec::new();
    for field in [&b"ssh-mldsa87-p384"[..], &signature] {
        blob.extend_from_slice(&(field.len() as u32).to_be_bytes());
        blob.extend_from_slice(field);
    }
    blob
}

#[test]
fn mldsa87_p384_signatures_require_both_components() {
    let key = KeyPair::generate(Algorithm::MlDsa87P384, "").unwrap();
    // Sign different messages until the ECDSA values cover both mpint forms:
    // with and without a leading zero byte.
    let mut seen = [false; 2];
    for round in 0..64u32 {
        let message = round.to_be_bytes();
        let signature = key.sign(&message).unwrap();
        key.public_key().verify(&message, &signature).unwrap();
        assert!(key.public_key().verify(b"other", &signature).is_err());
        let (mldsa, r, s) = mldsa87_p384_parts(&signature);
        for value in [&r, &s] {
            assert!(value.len() <= 49 && value[0] & 0x80 == 0);
            seen[usize::from(value[0] == 0)] = true;
        }
        assert_eq!(mldsa87_p384_blob(&mldsa, &r, &s), signature);

        let mut tampered = mldsa.clone();
        tampered[0] ^= 1;
        let blob = mldsa87_p384_blob(&tampered, &r, &s);
        assert!(key.public_key().verify(&message, &blob).is_err());
        let mut tampered = s.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let blob = mldsa87_p384_blob(&mldsa, &r, &tampered);
        assert!(key.public_key().verify(&message, &blob).is_err());
        // A non-minimal mpint is rejected even though its value is right.
        let mut padded = vec![0];
        padded.extend_from_slice(&r);
        if r[0] != 0 {
            let blob = mldsa87_p384_blob(&mldsa, &padded, &s);
            assert!(key.public_key().verify(&message, &blob).is_err());
        }
        if seen == [true, true] {
            break;
        }
    }
    assert_eq!(seen, [true, true]);
}

#[test]
fn mldsa87_p384_public_keys_need_a_valid_uncompressed_point() {
    let key = KeyPair::generate(Algorithm::MlDsa87P384, "").unwrap();
    let blob = key.public_key().to_blob();
    // string name (4 + 16), string key (4 + 2592 + 4 + 97).
    assert_eq!(blob.len(), 4 + 16 + 4 + 2592 + 4 + 97);
    let point = 4 + 16 + 4 + 2592 + 4;
    assert_eq!(blob[point], 0x04);
    let encode = |blob: &[u8]| format!("ssh-mldsa87-p384 {}", STANDARD.encode(blob));
    assert!(PublicKey::from_openssh(&encode(&blob)).is_ok());
    for (offset, flip) in [(point, 0x06), (blob.len() - 1, 0x01)] {
        let mut tampered = blob.clone();
        tampered[offset] ^= flip;
        assert_eq!(
            PublicKey::from_openssh(&encode(&tampered))
                .unwrap_err()
                .code,
            Code::InvalidArgument
        );
    }
}

#[test]
fn certificates_for_every_algorithm_pair() {
    for ca_algorithm in Algorithm::ALL {
        for user_algorithm in Algorithm::ALL {
            let ca = KeyPair::generate(ca_algorithm, "ca").unwrap();
            let user = KeyPair::generate(user_algorithm, "user").unwrap();
            let cert = certificate(&ca, &user);
            assert!(cert.starts_with(user_algorithm.certificate_type()));
            let certified = signing::verify_certificate(ca.public_key(), &cert).unwrap();
            assert_eq!(certified.to_blob(), user.public_key().to_blob());
            let other = KeyPair::generate(ca_algorithm, "other").unwrap();
            assert!(signing::verify_certificate(other.public_key(), &cert).is_err());
            if (ca_algorithm, user_algorithm) == (Algorithm::Ed25519, Algorithm::Ed25519) {
                // ssh-key cannot represent the composite key types.
                let parsed = ssh_key::Certificate::from_openssh(&cert).unwrap();
                assert_eq!(parsed.valid_principals(), ["alice"]);
                assert_eq!(parsed.serial(), 7);
            }
        }
    }
}

#[test]
fn malformed_keys_are_rejected() {
    let key = KeyPair::generate(Algorithm::MlDsa44Ed25519, "").unwrap();
    let pem = key.to_openssh().unwrap();
    let public = key.public_key().to_openssh().unwrap();
    for input in [
        public.clone(),
        pem.replace("-----END", "AAAA\n-----END"),
        "x".repeat(8193),
    ] {
        assert_eq!(
            KeyPair::from_openssh(&input).unwrap_err().code,
            Code::InvalidArgument
        );
    }
    let mut fields: Vec<&str> = public.split(' ').collect();
    fields[0] = "ssh-ed25519";
    assert!(PublicKey::from_openssh(&fields.join(" ")).is_err());
    assert!(PublicKey::from_openssh("ssh-rsa AAAAB3NzaC1yc2E=").is_err());
}

#[test]
fn openssh_interoperability() {
    let Some((keygen, supported)) = ssh_keygen() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = Process::new(&keygen).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "ssh-keygen {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let mut users = Vec::new();
    for &algorithm in supported.iter().filter(|&&a| a != Algorithm::Ed25519) {
        // OpenSSH reads keys written here.
        let ours = KeyPair::generate(algorithm, "ours").unwrap();
        let ours_path = dir.path().join(format!("ours-{algorithm}"));
        easy_sshca::config::exclusive(&ours_path, ours.to_openssh().unwrap().as_bytes(), 0o600)
            .unwrap();
        let derived = run(&["-y", "-f", ours_path.to_str().unwrap()]);
        assert_eq!(
            PublicKey::from_openssh(derived.trim()).unwrap().to_blob(),
            ours.public_key().to_blob()
        );

        // Keys written by OpenSSH parse here.
        let theirs_path = dir.path().join(format!("theirs-{algorithm}"));
        run(&[
            "-q",
            "-t",
            algorithm.name(),
            "-N",
            "",
            "-C",
            "theirs",
            "-f",
            theirs_path.to_str().unwrap(),
        ]);
        let theirs =
            KeyPair::from_openssh(&std::fs::read_to_string(&theirs_path).unwrap()).unwrap();
        assert_eq!(theirs.comment(), "theirs");
        assert_eq!(theirs.algorithm(), algorithm);
        let theirs_public =
            std::fs::read_to_string(format!("{}.pub", theirs_path.display())).unwrap();
        assert_eq!(
            &PublicKey::from_openssh(&theirs_public).unwrap(),
            theirs.public_key()
        );
        // Signatures from OpenSSH keys verify here and the reverse.
        let signature = theirs.sign(b"message").unwrap();
        theirs.public_key().verify(b"message", &signature).unwrap();

        users.push((ours, ours_path));
        users.push((theirs, theirs_path));
    }

    // OpenSSH verifies signatures and certificates from every CA and user pair.
    for &ca_algorithm in &supported {
        for (user, user_key) in &users {
            let ca = KeyPair::generate(ca_algorithm, "ca").unwrap();
            let cert_path = dir.path().join(format!("{ca_algorithm}-cert.pub"));
            let cert = certificate(&ca, user);

            // ssh-keygen -L checks the CA signature: a flipped bit in the
            // signature's last component makes it fail.
            let (certificate_type, encoded) = cert.split_once(' ').unwrap();
            let mut blob = STANDARD.decode(encoded).unwrap();
            *blob.last_mut().unwrap() ^= 1;
            std::fs::write(
                &cert_path,
                format!("{certificate_type} {}", STANDARD.encode(&blob)),
            )
            .unwrap();
            let tampered = Process::new(&keygen)
                .args(["-L", "-f", cert_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                !tampered.status.success(),
                "{ca_algorithm} CA accepted a bad signature"
            );

            std::fs::write(&cert_path, cert).unwrap();
            let listing = run(&["-L", "-f", cert_path.to_str().unwrap()]);
            assert!(listing.contains("alice"), "{listing}");
            assert!(listing.contains("Serial: 7"), "{listing}");
            assert!(
                listing.contains(&ca.public_key().fingerprint()),
                "{listing}"
            );

            // ssh-keygen -Y verify checks a signature made with the certificate.
            let message = dir.path().join("message");
            std::fs::write(&message, b"payload").unwrap();
            let principals = dir.path().join("allowed_signers");
            std::fs::write(
                &principals,
                format!(
                    "alice cert-authority,namespaces=\"file\" {}\n",
                    ca.public_key().to_openssh().unwrap()
                ),
            )
            .unwrap();
            let user_cert = PathBuf::from(format!("{}-cert.pub", user_key.display()));
            std::fs::copy(&cert_path, &user_cert).unwrap();
            run(&[
                "-q",
                "-Y",
                "sign",
                "-n",
                "file",
                "-f",
                user_cert.to_str().unwrap(),
                message.to_str().unwrap(),
            ]);
            let verify = Process::new(&keygen)
                .args([
                    "-Y",
                    "verify",
                    "-n",
                    "file",
                    "-I",
                    "alice",
                    "-f",
                    principals.to_str().unwrap(),
                    "-s",
                ])
                .arg(format!("{}.sig", message.display()))
                .stdin(std::fs::File::open(&message).unwrap())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&verify.stderr);
            if ca_algorithm == Algorithm::MlDsa87P384 {
                // -Y verify only allows a fixed list of CA algorithms, which
                // does not include ssh-mldsa87-p384 yet. -L above already
                // verified the CA signature while parsing the certificate.
                assert!(
                    stderr.contains("disallowed algorithm ssh-mldsa87-p384"),
                    "{stderr}"
                );
            } else {
                assert!(
                    verify.status.success(),
                    "{ca_algorithm} CA, {} user: {stderr}",
                    user.algorithm(),
                );
            }
            std::fs::remove_file(format!("{}.sig", message.display())).unwrap();
            std::fs::remove_file(&user_cert).unwrap();
        }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    secret: String,
    admin: String,
    token: String,
    db: Database,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.db");
        let secret = auth::random_secret().to_string();
        let admin = auth::new_key(auth::KeyKind::Admin).to_string();
        Database::initialize(&path, &secret, &admin, "Migration test").unwrap();
        let mut db = Database::open(&path, &secret).unwrap();
        for (op, command) in [
            (
                Operation::CreateZone,
                Command {
                    name: "production".into(),
                    max_duration: 3600,
                    ..cmd()
                },
            ),
            (
                Operation::CreateUser,
                Command {
                    name: "alice".into(),
                    max_duration: 3600,
                    ..cmd()
                },
            ),
            (
                Operation::GrantZone,
                Command {
                    user: "alice".into(),
                    zone: "production".into(),
                    ..cmd()
                },
            ),
        ] {
            db.execute(op, &admin, &command).unwrap();
        }
        let token = db
            .execute(
                Operation::CreateAccessToken,
                &admin,
                &Command {
                    user: "alice".into(),
                    name: "laptop".into(),
                    max_duration: 3600,
                    ..cmd()
                },
            )
            .unwrap()
            .api_key;
        Self {
            dir,
            secret,
            admin,
            token,
            db,
        }
    }

    fn admin(&mut self, op: Operation, command: Command) -> easy_sshca::error::Result<Reply> {
        self.db.execute(op, &self.admin, &command)
    }

    fn migrate(&mut self, op: Operation) -> easy_sshca::error::Result<Reply> {
        self.admin(
            op,
            Command {
                name: "production".into(),
                algorithm: "mldsa44-ed25519".into(),
                ..cmd()
            },
        )
    }

    fn public_key(&mut self) -> Reply {
        self.db
            .execute(
                Operation::GetPublicKey,
                "",
                &Command {
                    zone: "production".into(),
                    ..cmd()
                },
            )
            .unwrap()
    }

    /// Sign a fresh user key and return the CA public key that verifies it.
    fn sign(&mut self, user: Algorithm) -> String {
        let user = KeyPair::generate(user, "user").unwrap();
        let reply = self
            .db
            .execute(
                Operation::SignCertificate,
                &self.token,
                &Command {
                    zone: "production".into(),
                    public_key: user.public_key().to_openssh().unwrap(),
                    duration: 60,
                    ..cmd()
                },
            )
            .unwrap();
        let ca = PublicKey::from_openssh(&self.public_key().public_key).unwrap();
        signing::verify_certificate(&ca, &reply.certificate).unwrap();
        reply.certificate
    }

    fn zone(&mut self) -> easy_sshca::protocol::Resource {
        self.admin(Operation::ListZones, cmd()).unwrap().resources[0].clone()
    }
}

#[test]
fn zones_can_be_created_with_mldsa44_ed25519() {
    let mut f = Fixture::new();
    let created = f
        .admin(
            Operation::CreateZone,
            Command {
                name: "quantum".into(),
                max_duration: 60,
                algorithm: "mldsa44-ed25519".into(),
                ..cmd()
            },
        )
        .unwrap();
    assert_eq!(created.resources[0].algorithm, "mldsa44-ed25519");
    let public =
        f.db.execute(
            Operation::GetPublicKey,
            "",
            &Command {
                zone: "quantum".into(),
                ..cmd()
            },
        )
        .unwrap();
    assert!(public.public_key.starts_with("ssh-mldsa44-ed25519 "));
    assert_eq!(
        f.admin(
            Operation::CreateZone,
            Command {
                name: "unknown".into(),
                max_duration: 60,
                algorithm: "rsa".into(),
                ..cmd()
            },
        )
        .unwrap_err()
        .code,
        Code::InvalidArgument
    );

    // An mldsa44-ed25519 CA key generated elsewhere can be imported.
    let imported = KeyPair::generate(Algorithm::MlDsa44Ed25519, "imported").unwrap();
    let reply = f
        .admin(
            Operation::ImportZone,
            Command {
                name: "imported".into(),
                max_duration: 60,
                secret: imported.to_openssh().unwrap().to_string(),
                ..cmd()
            },
        )
        .unwrap();
    assert_eq!(
        reply.resources[0].fingerprint,
        imported.public_key().fingerprint()
    );
}

#[test]
fn migration_publishes_then_switches_and_retires_the_ca_key() {
    let mut f = Fixture::new();
    assert!(
        f.sign(Algorithm::MlDsa44Ed25519)
            .starts_with("ssh-mldsa44-ed25519-cert ")
    );
    let original = f.public_key();
    assert!(original.public_key.starts_with("ssh-ed25519 "));
    assert!(original.migration_public_key.is_empty());
    assert_eq!(f.zone().algorithm, "ed25519");

    for op in [
        Operation::FinishZoneMigration,
        Operation::AbortZoneMigration,
    ] {
        let error = f.migrate(op).unwrap_err();
        assert_eq!(error.code, Code::FailedPrecondition);
        assert_eq!(error.reason, "NO_MIGRATION");
    }

    let started = f.migrate(Operation::StartZoneMigration).unwrap();
    assert_eq!(started.public_key, original.public_key);
    assert!(
        started
            .migration_public_key
            .starts_with("ssh-mldsa44-ed25519 ")
    );
    let error = f.migrate(Operation::StartZoneMigration).unwrap_err();
    assert_eq!(error.reason, "MIGRATION_PENDING");

    // Hosts can fetch both keys while the zone still signs with the old one.
    let during = f.public_key();
    assert_eq!(during.public_key, original.public_key);
    assert_eq!(during.migration_public_key, started.migration_public_key);
    assert_eq!(
        during.migration_fingerprint,
        PublicKey::from_openssh(&started.migration_public_key)
            .unwrap()
            .fingerprint()
    );
    let zone = f.zone();
    assert_eq!(zone.algorithm, "ed25519");
    assert_eq!(zone.migration_algorithm, "mldsa44-ed25519");
    assert_eq!(zone.migration_fingerprint, during.migration_fingerprint);
    f.sign(Algorithm::Ed25519);

    // The pending key survives a restart.
    drop(f.db);
    f.db = Database::open(&f.dir.path().join("ca.db"), &f.secret).unwrap();
    assert_eq!(
        f.public_key().migration_public_key,
        started.migration_public_key
    );

    let retired: String =
        f.db.connection()
            .query_row("SELECT private_key FROM zones", [], |row| row.get(0))
            .unwrap();
    let finished = f.migrate(Operation::FinishZoneMigration).unwrap();
    assert_eq!(finished.public_key, started.migration_public_key);
    let after = f.public_key();
    assert_eq!(after.public_key, started.migration_public_key);
    assert!(after.migration_public_key.is_empty());
    assert_eq!(f.zone().algorithm, "mldsa44-ed25519");
    assert!(
        f.sign(Algorithm::Ed25519)
            .starts_with("ssh-ed25519-cert-v01@openssh.com ")
    );
    f.sign(Algorithm::MlDsa44Ed25519);

    // The new key is used after a restart, and the old key is retired.
    drop(f.db);
    f.db = Database::open(&f.dir.path().join("ca.db"), &f.secret).unwrap();
    f.sign(Algorithm::Ed25519);
    let error = f
        .admin(
            Operation::ImportZone,
            Command {
                name: "reused".into(),
                max_duration: 60,
                secret: retired,
                ..cmd()
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, "DUPLICATE_CA");
    let serials: Vec<u64> =
        f.db.connection()
            .prepare("SELECT serial FROM issued_certificates ORDER BY serial")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    assert_eq!(serials, [1, 2, 3, 4, 5]);
}

#[test]
fn zones_can_use_and_migrate_to_mldsa87_p384() {
    let mut f = Fixture::new();
    let created = f
        .admin(
            Operation::CreateZone,
            Command {
                name: "strong".into(),
                max_duration: 60,
                algorithm: "mldsa87-p384".into(),
                ..cmd()
            },
        )
        .unwrap();
    assert_eq!(created.resources[0].algorithm, "mldsa87-p384");

    let imported = KeyPair::generate(Algorithm::MlDsa87P384, "imported").unwrap();
    let reply = f
        .admin(
            Operation::ImportZone,
            Command {
                name: "imported".into(),
                max_duration: 60,
                secret: imported.to_openssh().unwrap().to_string(),
                ..cmd()
            },
        )
        .unwrap();
    assert_eq!(
        reply.resources[0].fingerprint,
        imported.public_key().fingerprint()
    );

    let migrate = |f: &mut Fixture, op| {
        f.admin(
            op,
            Command {
                name: "production".into(),
                algorithm: "mldsa87-p384".into(),
                ..cmd()
            },
        )
        .unwrap()
    };
    // Migrate ed25519 to mldsa44-ed25519, then on to mldsa87-p384.
    f.migrate(Operation::StartZoneMigration).unwrap();
    f.migrate(Operation::FinishZoneMigration).unwrap();
    assert_eq!(f.zone().algorithm, "mldsa44-ed25519");
    let started = migrate(&mut f, Operation::StartZoneMigration);
    assert!(
        started
            .migration_public_key
            .starts_with("ssh-mldsa87-p384 ")
    );
    assert_eq!(f.zone().migration_algorithm, "mldsa87-p384");
    migrate(&mut f, Operation::FinishZoneMigration);
    assert_eq!(f.zone().algorithm, "mldsa87-p384");
    assert_eq!(f.public_key().public_key, started.migration_public_key);
    for user in Algorithm::ALL {
        assert!(f.sign(user).starts_with(user.certificate_type()));
    }
}

#[test]
fn aborted_and_removed_migrations_retire_the_pending_key() {
    let mut f = Fixture::new();
    let original = f.public_key();
    f.migrate(Operation::StartZoneMigration).unwrap();
    let pending: String =
        f.db.connection()
            .query_row("SELECT private_key FROM zone_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
    let aborted = f.migrate(Operation::AbortZoneMigration).unwrap();
    assert_eq!(aborted.public_key, original.public_key);
    assert!(f.public_key().migration_public_key.is_empty());
    assert_eq!(f.public_key().public_key, original.public_key);
    f.sign(Algorithm::Ed25519);
    let error = f
        .admin(
            Operation::ImportZone,
            Command {
                name: "reused".into(),
                max_duration: 60,
                secret: pending,
                ..cmd()
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, "DUPLICATE_CA");

    // A migration can start again, and removing the zone retires its pending key.
    f.migrate(Operation::StartZoneMigration).unwrap();
    f.admin(
        Operation::RemoveZone,
        Command {
            name: "production".into(),
            ..cmd()
        },
    )
    .unwrap();
    let remaining: u64 =
        f.db.connection()
            .query_row("SELECT count(*) FROM zone_migrations", [], |row| row.get(0))
            .unwrap();
    assert_eq!(remaining, 0);
    let retired: u64 =
        f.db.connection()
            .query_row("SELECT count(*) FROM retired_zone_keys", [], |row| {
                row.get(0)
            })
            .unwrap();
    assert_eq!(retired, 2);
    assert_eq!(
        f.migrate(Operation::StartZoneMigration).unwrap_err().code,
        Code::NotFound
    );
}

#[test]
fn databases_without_migration_tables_are_upgraded() {
    let f = Fixture::new();
    f.db.connection()
        .execute_batch("DROP TABLE zone_migrations; DROP TABLE retired_zone_keys;")
        .unwrap();
    drop(f.db);
    let mut f = Fixture {
        db: Database::open(&f.dir.path().join("ca.db"), &f.secret).unwrap(),
        ..f
    };
    f.migrate(Operation::StartZoneMigration).unwrap();
    f.migrate(Operation::FinishZoneMigration).unwrap();
    f.sign(Algorithm::Ed25519);
}
