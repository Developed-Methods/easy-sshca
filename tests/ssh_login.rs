use easy_sshca::protocol::Operation;
use easy_sshca::{
    auth, config,
    protocol::Command,
    signing::{Algorithm, KeyPair},
    storage::Database,
};
use std::{
    path::PathBuf,
    process::{Command as Process, Stdio},
    time::Duration,
};
fn request() -> Command {
    Command {
        request_id: auth::new_id(),
        ..Default::default()
    }
}
struct Daemon(std::process::Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "requires /usr/sbin/sshd and a login-capable local account"]
fn certificate_login_and_expiry() {
    login_and_expiry(Algorithm::Ed25519, Algorithm::Ed25519);
}

/// Every pairing of CA and user key algorithms. Set `EASY_SSHCA_OPENSSH_DIR`
/// to an OpenSSH 10.6 or later build directory (containing `sshd`,
/// `sshd-session`, `sshd-auth` and `ssh`) unless the system OpenSSH supports
/// ssh-mldsa44-ed25519. Skipped when the OpenSSH under test does not.
#[test]
#[ignore = "requires /usr/sbin/sshd and a login-capable local account"]
fn mldsa44_ed25519_certificate_login_and_expiry() {
    if !OpenSsh::find().supports(Algorithm::MlDsa44Ed25519) {
        return;
    }
    for ca in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
        for user in [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519] {
            if (ca, user) != (Algorithm::Ed25519, Algorithm::Ed25519) {
                login_and_expiry(ca, user);
            }
        }
    }
}

/// Every pairing with ssh-mldsa87-p384. Set `EASY_SSHCA_OPENSSH_DIR` to an
/// OpenSSH build from after 10.6 that supports it. Skipped when the OpenSSH
/// under test does not.
#[test]
#[ignore = "requires /usr/sbin/sshd and a login-capable local account"]
fn mldsa87_p384_certificate_login_and_expiry() {
    if !OpenSsh::find().supports(Algorithm::MlDsa87P384) {
        return;
    }
    for ca in Algorithm::ALL {
        for user in Algorithm::ALL {
            if ca == Algorithm::MlDsa87P384 || user == Algorithm::MlDsa87P384 {
                login_and_expiry(ca, user);
            }
        }
    }
}

/// The OpenSSH programs to test against.
struct OpenSsh {
    sshd: PathBuf,
    ssh: PathBuf,
    /// Extra sshd configuration for an uninstalled build.
    config: String,
}

impl OpenSsh {
    fn find() -> Self {
        match std::env::var_os("EASY_SSHCA_OPENSSH_DIR") {
            Some(dir) => {
                let dir = PathBuf::from(dir);
                Self {
                    sshd: dir.join("sshd"),
                    ssh: dir.join("ssh"),
                    config: format!(
                        "SshdSessionPath {}\nSshdAuthPath {}\n",
                        dir.join("sshd-session").display(),
                        dir.join("sshd-auth").display()
                    ),
                }
            }
            None => Self {
                sshd: "/usr/sbin/sshd".into(),
                ssh: "ssh".into(),
                config: String::new(),
            },
        }
    }

    /// Whether this OpenSSH supports a key type, per `ssh -Q key`. Prints a
    /// skip notice when it does not.
    fn supports(&self, algorithm: Algorithm) -> bool {
        let output = Process::new(&self.ssh)
            .args(["-Q", "key"])
            .output()
            .expect("cannot run ssh -Q key");
        let supported = String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == algorithm.ssh_name());
        if !supported {
            eprintln!(
                "skipping {algorithm} logins: {} does not support {}",
                self.ssh.display(),
                algorithm.ssh_name()
            );
        }
        supported
    }
}

fn login_and_expiry(ca_algorithm: Algorithm, user_algorithm: Algorithm) {
    let openssh = OpenSsh::find();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let username = String::from_utf8(Process::new("id").arg("-un").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    let host = KeyPair::generate(Algorithm::Ed25519, "host").unwrap();
    let client = KeyPair::generate(user_algorithm, "client").unwrap();
    config::exclusive(
        &root.join("host"),
        host.to_openssh().unwrap().as_bytes(),
        0o600,
    )
    .unwrap();
    config::exclusive(
        &root.join("client"),
        client.to_openssh().unwrap().as_bytes(),
        0o600,
    )
    .unwrap();
    let secret = auth::random_secret();
    let admin = auth::new_key(auth::KeyKind::Admin);
    let dbpath = root.join("ca.db");
    Database::initialize(&dbpath, &secret, &admin, "SSH login test").unwrap();
    let mut db = Database::open(&dbpath, &secret).unwrap();
    db.execute(
        Operation::CreateZone,
        &admin,
        &Command {
            name: "test".into(),
            max_duration: 60,
            algorithm: ca_algorithm.name().into(),
            ..request()
        },
    )
    .unwrap();
    db.execute(
        Operation::CreateUser,
        &admin,
        &Command {
            name: username.clone(),
            max_duration: 60,
            ..request()
        },
    )
    .unwrap();
    db.execute(
        Operation::GrantZone,
        &admin,
        &Command {
            user: username.clone(),
            zone: "test".into(),
            ..request()
        },
    )
    .unwrap();
    let token = db
        .execute(
            Operation::CreateAccessToken,
            &admin,
            &Command {
                user: username.clone(),
                name: "test".into(),
                max_duration: 60,
                ..request()
            },
        )
        .unwrap()
        .api_key;
    let ca = db
        .execute(
            Operation::GetPublicKey,
            "",
            &Command {
                zone: "test".into(),
                ..request()
            },
        )
        .unwrap();
    std::fs::write(root.join("ca.pub"), ca.public_key).unwrap();
    let signed = db
        .execute(
            Operation::SignCertificate,
            &token,
            &Command {
                zone: "test".into(),
                public_key: client.public_key().to_openssh().unwrap(),
                duration: 5,
                ..request()
            },
        )
        .unwrap();
    std::fs::write(root.join("client-cert.pub"), signed.certificate).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    // OpenSSH does not enable ssh-mldsa87-p384 by default: hosts must allow
    // it as a CA signature algorithm and as a user key type, and clients must
    // offer it.
    let mut sshd_algorithms = String::new();
    let mut client_algorithms = Vec::new();
    if ca_algorithm == Algorithm::MlDsa87P384 {
        sshd_algorithms.push_str("CASignatureAlgorithms +ssh-mldsa87-p384\n");
    }
    if user_algorithm == Algorithm::MlDsa87P384 {
        sshd_algorithms.push_str("PubkeyAcceptedAlgorithms +ssh-mldsa87-p384-cert\n");
        client_algorithms.extend(["-o", "PubkeyAcceptedAlgorithms=+ssh-mldsa87-p384-cert"]);
    }
    let config = format!("{}{sshd_algorithms}", openssh.config);
    std::fs::write(root.join("sshd_config"),format!("ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nPidFile {}\nTrustedUserCAKeys {}\nAuthorizedKeysFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nLogLevel VERBOSE\nAllowUsers {username}\n{}",root.join("host").display(),root.join("sshd.pid").display(),root.join("ca.pub").display(),config)).unwrap();
    let mut daemon = Daemon(
        Process::new(&openssh.sshd)
            .args(["-D", "-e", "-f"])
            .arg(root.join("sshd_config"))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(root.join("sshd.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if daemon.0.try_wait().unwrap().is_some() {
            panic!(
                "sshd failed: {}",
                std::fs::read_to_string(root.join("sshd.log")).unwrap()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let login = || {
        Process::new(&openssh.ssh)
            .args([
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=3",
                "-p",
                &port.to_string(),
            ])
            .args(&client_algorithms)
            .arg("-i")
            .arg(root.join("client"))
            .arg(format!("{username}@127.0.0.1"))
            .arg("true")
            .output()
            .unwrap()
    };
    let result = login();
    assert!(
        result.status.success(),
        "{ca_algorithm} CA, {user_algorithm} user: {}\n{}",
        String::from_utf8_lossy(&result.stderr),
        std::fs::read_to_string(root.join("sshd.log")).unwrap()
    );
    while auth::now() <= signed.expires_at {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!login().status.success());
}
