//! mldsa44-ed25519 keys, certificates and zone CA migration.
//!
//! The OpenSSH interoperability checks need `ssh-keygen` from OpenSSH 10.6 or
//! later. They use `EASY_SSHCA_OPENSSH_DIR` when it is set, otherwise the
//! `ssh-keygen` on `PATH`, and are skipped when neither supports the
//! algorithm.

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

/// An `ssh-keygen` that supports ssh-mldsa44-ed25519, if one is available.
fn ssh_keygen() -> Option<PathBuf> {
    let program = std::env::var_os("EASY_SSHCA_OPENSSH_DIR")
        .map(|dir| Path::new(&dir).join("ssh-keygen"))
        .unwrap_or_else(|| PathBuf::from("ssh-keygen"));
    let ssh = program.with_file_name("ssh");
    let output = Process::new(&ssh).args(["-Q", "key"]).output().ok()?;
    if String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == "ssh-mldsa44-ed25519")
    {
        Some(program)
    } else {
        eprintln!("skipping OpenSSH interoperability checks: no ssh-mldsa44-ed25519 support");
        None
    }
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
    for algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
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

#[test]
fn certificates_for_every_algorithm_pair() {
    for ca_algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
        for user_algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
            let ca = KeyPair::generate(ca_algorithm, "ca").unwrap();
            let user = KeyPair::generate(user_algorithm, "user").unwrap();
            let cert = certificate(&ca, &user);
            assert!(cert.starts_with(user_algorithm.certificate_type()));
            let certified = signing::verify_certificate(ca.public_key(), &cert).unwrap();
            assert_eq!(certified.to_blob(), user.public_key().to_blob());
            let other = KeyPair::generate(ca_algorithm, "other").unwrap();
            assert!(signing::verify_certificate(other.public_key(), &cert).is_err());
            if (ca_algorithm, user_algorithm) == (Algorithm::Ed25519, Algorithm::Ed25519) {
                // ssh-key cannot represent ssh-mldsa44-ed25519 keys.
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
    let Some(keygen) = ssh_keygen() else {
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

    // OpenSSH reads keys written here.
    let ours = KeyPair::generate(Algorithm::MlDsa44Ed25519, "ours").unwrap();
    let ours_path = dir.path().join("ours");
    easy_sshca::config::exclusive(&ours_path, ours.to_openssh().unwrap().as_bytes(), 0o600)
        .unwrap();
    let derived = run(&["-y", "-f", ours_path.to_str().unwrap()]);
    assert_eq!(
        PublicKey::from_openssh(derived.trim()).unwrap().to_blob(),
        ours.public_key().to_blob()
    );

    // Keys written by OpenSSH parse here.
    let theirs_path = dir.path().join("theirs");
    run(&[
        "-q",
        "-t",
        "mldsa44-ed25519",
        "-N",
        "",
        "-C",
        "theirs",
        "-f",
        theirs_path.to_str().unwrap(),
    ]);
    let theirs = KeyPair::from_openssh(&std::fs::read_to_string(&theirs_path).unwrap()).unwrap();
    assert_eq!(theirs.comment(), "theirs");
    let theirs_public = std::fs::read_to_string(dir.path().join("theirs.pub")).unwrap();
    assert_eq!(
        &PublicKey::from_openssh(&theirs_public).unwrap(),
        theirs.public_key()
    );

    // OpenSSH verifies signatures and certificates from every CA and user pair.
    for ca_algorithm in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
        for user in [&ours, &theirs] {
            let ca = KeyPair::generate(ca_algorithm, "ca").unwrap();
            let cert_path = dir.path().join(format!("{ca_algorithm}-cert.pub"));
            std::fs::write(&cert_path, certificate(&ca, user)).unwrap();
            let listing = run(&["-L", "-f", cert_path.to_str().unwrap()]);
            assert!(listing.contains("alice"), "{listing}");
            assert!(listing.contains("Serial: 7"), "{listing}");
            assert!(
                listing.contains(&ca.public_key().fingerprint()),
                "{listing}"
            );

            // ssh-keygen -Y verify checks a CA-signed certificate's signature.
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
            let user_key = if std::ptr::eq(user, &ours) {
                &ours_path
            } else {
                &theirs_path
            };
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
            assert!(
                verify.status.success(),
                "{ca_algorithm} CA: {}",
                String::from_utf8_lossy(&verify.stderr)
            );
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
