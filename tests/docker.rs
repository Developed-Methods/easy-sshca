//! Docker integration tests: the CA server, the CLI and real SSH hosts.
//!
//! Each test starts its own environment from `tests/docker/compose.yaml`:
//!
//! - `ca` runs the server.
//! - `client` runs the admin and user CLI and the SSH client.
//! - `host-pq` runs an OpenSSH development build with ed25519,
//!   mldsa44-ed25519 and mldsa87-p384 (enabled in sshd_config).
//! - `host-stock` runs Debian's OpenSSH 10.0, with no composite algorithms.
//!
//! Hosts fetch their TrustedUserCAKeys from the CA's ca.pub endpoint
//! (`refresh-ca.sh`), and the client logs in with certificates from the CLI.
//!
//! The tests need Docker with Compose v2, so they are ignored by default:
//!
//! ```sh
//! cargo test --test docker -- --ignored
//! ```
//!
//! Set `EASY_SSHCA_DOCKER_KEEP=1` to leave the containers running afterwards.
//! Remove them with `docker compose -p easy-sshca-it-<test> down -v`.

use easy_sshca::signing::{self, Algorithm, PublicKey};
use std::{
    process::{Command, Output},
    sync::OnceLock,
    thread,
    time::Duration,
};

const COMPOSE_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/docker/compose.yaml");
const ADMIN_CONFIG: &str = "/state/ca/admin.yaml";
const ALICE_CONFIG: &str = "/root/alice.yaml";

fn compose(project: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new("docker");
    command.args(["compose", "-f", COMPOSE_FILE]);
    if let Some(project) = project {
        command.args(["-p", project]);
    }
    command
        .args(args)
        .output()
        .expect("cannot run docker compose")
}

/// Stdout on success, otherwise stdout and stderr.
fn result(output: Output) -> Result<String, String> {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// Build the images once for every test in this run.
fn build_images() {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        if let Err(error) = result(compose(None, &["build", "--quiet"])) {
            panic!("docker compose build failed:\n{error}");
        }
    });
}

#[track_caller]
fn assert_fails(result: Result<String, String>, pattern: &str) {
    match result {
        Ok(output) => panic!("expected a failure with {pattern:?}, got: {output}"),
        Err(error) => assert!(
            error.contains(pattern),
            "expected {pattern:?} in the error: {error}"
        ),
    }
}

#[track_caller]
fn assert_signed_by(certificate: &str, ca: &PublicKey) {
    if let Err(error) = signing::verify_certificate(ca, certificate) {
        panic!("certificate is not signed by {ca:?}: {error:?}");
    }
}

/// A running Compose project. Dropping it removes its containers and
/// volumes, after printing the service logs if the test failed.
struct Environment {
    project: String,
}

impl Environment {
    /// Start the CA and hosts, unlock the CA and create the user alice.
    fn start(name: &str) -> Self {
        build_images();
        let environment = Self {
            project: format!("easy-sshca-it-{name}"),
        };
        // Remove anything a previous, interrupted run left behind.
        environment.compose(&["down", "-v", "--remove-orphans"]);
        environment.compose_ok(&["up", "-d", "--wait"]);
        environment.admin(&["server", "unlock"]);
        environment.admin(&["admin", "user", "add", "alice", "--max-duration", "1d"]);
        environment
    }

    fn compose(&self, args: &[&str]) -> Output {
        compose(Some(&self.project), args)
    }

    #[track_caller]
    fn compose_ok(&self, args: &[&str]) -> String {
        result(self.compose(args))
            .unwrap_or_else(|error| panic!("docker compose {args:?}: {error}"))
    }

    fn exec(&self, service: &str, args: &[&str]) -> Result<String, String> {
        let mut command = vec!["exec", "-T", service];
        command.extend_from_slice(args);
        result(self.compose(&command))
    }

    /// Run a command in the client container; it must succeed.
    #[track_caller]
    fn client(&self, args: &[&str]) -> String {
        self.exec("client", args)
            .unwrap_or_else(|error| panic!("client {args:?}: {error}"))
    }

    fn try_admin(&self, args: &[&str]) -> Result<String, String> {
        let mut command = vec!["easy-sshca", "--config", ADMIN_CONFIG];
        command.extend_from_slice(args);
        self.exec("client", &command)
    }

    #[track_caller]
    fn admin(&self, args: &[&str]) -> String {
        self.try_admin(args)
            .unwrap_or_else(|error| panic!("admin {args:?}: {error}"))
    }

    /// Give alice a fresh access token. The server allows 10 certificates
    /// per minute per token, so each group of scenarios uses its own token.
    fn new_token(&self, name: &str) {
        self.client(&["rm", "-f", ALICE_CONFIG]);
        self.admin(&[
            "admin",
            "access-token",
            "add",
            "--user",
            "alice",
            "--name",
            name,
            "--max-duration",
            "1d",
            "-o",
            ALICE_CONFIG,
        ]);
    }

    /// Create an ed25519 zone and grant alice access to it.
    fn add_zone(&self, zone: &str) {
        self.admin(&["admin", "zone", "add", zone, "--max-duration", "1d"]);
        self.admin(&["admin", "user", "zone", "grant", "alice", zone]);
    }

    /// The CA keys the server publishes for a zone, current key first.
    fn ca_keys(&self, zone: &str) -> Vec<PublicKey> {
        let url = format!("https://ca:9444/zones/{zone}/ca.pub");
        self.client(&["curl", "-fsSk", &url])
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| PublicKey::from_openssh(line).unwrap())
            .collect()
    }

    /// The host replaces its trusted CA keys with the zones' published keys.
    fn refresh(&self, host: &str, zones: &[&str]) {
        let mut command = vec!["refresh-ca.sh"];
        command.extend_from_slice(zones);
        if let Err(error) = self.exec(host, &command) {
            panic!("refreshing {host}: {error}");
        }
    }

    fn trusted_keys(&self, host: &str) -> String {
        self.exec(host, &["cat", "/etc/ssh/trusted_user_ca_keys"])
            .unwrap()
    }

    fn trusted_key_count(&self, host: &str) -> usize {
        self.trusted_keys(host)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count()
    }

    /// A user key at /root/keys/NAME.
    fn gen_key(&self, name: &str, algorithm: Algorithm) {
        self.client(&["mkdir", "-p", "-m", "700", "/root/keys"]);
        let file = format!("/root/keys/{name}");
        self.client(&[
            "easy-sshca",
            "--config",
            ALICE_CONFIG,
            "gen-key",
            "--type",
            algorithm.name(),
            "--file",
            &file,
        ]);
    }

    /// Certify /root/keys/KEY.pub as alice.
    fn sign(&self, key: &str, zone: &str, duration: &str) -> Result<String, String> {
        let file = format!("/root/keys/{key}.pub");
        self.exec(
            "client",
            &[
                "easy-sshca",
                "--config",
                ALICE_CONFIG,
                "sign",
                zone,
                "--file",
                &file,
                "--duration",
                duration,
                "--force",
            ],
        )
    }

    /// Certify KEY for an hour and freeze the key and certificate as NAME, so
    /// a login with NAME always presents this certificate. Returns the
    /// certificate.
    #[track_caller]
    fn certify(&self, key: &str, zone: &str, name: &str) -> String {
        self.certify_for(key, zone, "1h", name)
    }

    #[track_caller]
    fn certify_for(&self, key: &str, zone: &str, duration: &str, name: &str) -> String {
        if let Err(error) = self.sign(key, zone, duration) {
            panic!("signing {key} for {zone}: {error}");
        }
        let script = format!(
            "mkdir -p -m 700 /root/certs/{name} \
             && cp /root/keys/{key} /root/certs/{name}/id \
             && cp /root/keys/{key}.pub /root/certs/{name}/id.pub \
             && cp /root/keys/{key}-cert.pub /root/certs/{name}/id-cert.pub"
        );
        self.client(&["sh", "-c", &script]);
        self.client(&["cat", &format!("/root/certs/{name}/id-cert.pub")])
    }

    fn login(&self, host: &str, user: &str, certificate: &str) -> Result<String, String> {
        let key = format!("/root/certs/{certificate}/id");
        let target = format!("{user}@{host}");
        self.exec("client", &["ssh", "-i", &key, &target, "whoami"])
    }

    #[track_caller]
    fn assert_login(&self, host: &str, user: &str, certificate: &str) {
        match self.login(host, user, certificate) {
            Ok(output) if output.trim() == user => {}
            other => panic!("{certificate} could not log in to {host} as {user}: {other:?}"),
        }
    }

    /// The login is refused by sshd, not failed for another reason such as a
    /// dead host.
    #[track_caller]
    fn assert_denied(&self, host: &str, user: &str, certificate: &str) {
        match self.login(host, user, certificate) {
            Err(error) if error.contains("Permission denied (publickey)") => {}
            other => panic!("{certificate} was not refused by {host} as {user}: {other:?}"),
        }
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        if thread::panicking() {
            let logs = self.compose(&[
                "logs",
                "--no-color",
                "--tail",
                "40",
                "ca",
                "host-pq",
                "host-stock",
            ]);
            eprintln!(
                "--- {} service logs ---\n{}",
                self.project,
                String::from_utf8_lossy(&logs.stdout)
            );
        }
        if std::env::var_os("EASY_SSHCA_DOCKER_KEEP").is_none() {
            self.compose(&["down", "-v", "--remove-orphans"]);
        }
    }
}

#[test]
#[ignore = "requires Docker with Compose v2"]
fn basic_signing_and_login() {
    let env = Environment::start("basic");
    env.new_token("basic");

    // Sign an ed25519 key and log in to both hosts.
    env.add_zone("basic");
    env.refresh("host-pq", &["basic"]);
    env.refresh("host-stock", &["basic"]);
    env.gen_key("ed25519", Algorithm::Ed25519);
    let certificate = env.certify("ed25519", "basic", "basic");
    let ca = env.ca_keys("basic");
    assert_eq!(ca.len(), 1);
    assert_eq!(ca[0].algorithm(), Algorithm::Ed25519);
    assert_signed_by(&certificate, &ca[0]);
    env.assert_login("host-pq", "alice", "basic");
    env.assert_login("host-stock", "alice", "basic");

    // The certificate principal is enforced.
    env.assert_denied("host-pq", "bob", "basic");
    env.assert_denied("host-stock", "bob", "basic");

    // Hosts only accept CAs they trust.
    env.refresh("host-stock", &[]);
    env.assert_denied("host-stock", "alice", "basic");
    env.refresh("host-stock", &["basic"]);
    env.assert_login("host-stock", "alice", "basic");

    // Zone grants are enforced.
    env.admin(&["admin", "zone", "add", "restricted", "--max-duration", "1d"]);
    assert_fails(env.sign("ed25519", "restricted", "1h"), "access denied");

    // Certificates expire.
    env.certify_for("ed25519", "basic", "5s", "short");
    env.assert_login("host-pq", "alice", "short");
    thread::sleep(Duration::from_secs(7));
    env.assert_denied("host-pq", "alice", "short");

    // A removed access token can no longer sign.
    env.admin(&[
        "admin",
        "access-token",
        "remove",
        "--user",
        "alice",
        "--name",
        "basic",
    ]);
    assert_fails(env.sign("ed25519", "basic", "1h"), "invalid credential");
    env.new_token("basic-2");
    env.sign("ed25519", "basic", "1h").unwrap();

    // Import an existing CA made by ssh-keygen.
    env.client(&[
        "ssh-keygen",
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "imported-ca",
        "-f",
        "/root/imported_ca",
    ]);
    env.admin(&[
        "admin",
        "zone",
        "import",
        "imported",
        "--file",
        "/root/imported_ca",
    ]);
    env.admin(&["admin", "user", "zone", "grant", "alice", "imported"]);
    let imported = PublicKey::from_openssh(&env.client(&["cat", "/root/imported_ca.pub"])).unwrap();
    assert_eq!(env.ca_keys("imported"), std::slice::from_ref(&imported));
    env.refresh("host-stock", &["imported"]);
    let certificate = env.certify("ed25519", "imported", "imported");
    assert_signed_by(&certificate, &imported);
    env.assert_login("host-stock", "alice", "imported");
    assert_fails(
        env.try_admin(&[
            "admin",
            "zone",
            "import",
            "imported-again",
            "--file",
            "/root/imported_ca",
        ]),
        "already belongs to a zone",
    );

    // A restarted CA stays locked until it is unlocked.
    env.compose_ok(&["restart", "ca"]);
    env.compose_ok(&["up", "-d", "--wait", "ca"]);
    assert_fails(env.sign("ed25519", "basic", "1h"), "locked");
    env.admin(&["server", "unlock"]);
    env.certify("ed25519", "basic", "after-restart");
    env.assert_login("host-pq", "alice", "after-restart");
}

#[test]
#[ignore = "requires Docker with Compose v2"]
fn ca_migration() {
    let env = Environment::start("migration");
    env.new_token("migration");

    // An ed25519 zone with logins on both hosts.
    env.add_zone("prod");
    env.gen_key("ed25519", Algorithm::Ed25519);
    env.gen_key("mldsa44", Algorithm::MlDsa44Ed25519);
    env.gen_key("mldsa87", Algorithm::MlDsa87P384);
    env.refresh("host-pq", &["prod"]);
    env.refresh("host-stock", &["prod"]);
    let v1 = env.certify("ed25519", "prod", "v1");
    let [ed25519_ca] = <[PublicKey; 1]>::try_from(env.ca_keys("prod")).unwrap();
    assert_eq!(ed25519_ca.algorithm(), Algorithm::Ed25519);
    assert_signed_by(&v1, &ed25519_ca);
    env.assert_login("host-pq", "alice", "v1");
    env.assert_login("host-stock", "alice", "v1");

    // Start ed25519 -> mldsa44-ed25519. Hosts trust both keys, and the zone
    // keeps signing with ed25519.
    env.admin(&["admin", "zone", "migrate", "start", "prod"]);
    let zones = env.admin(&["admin", "zone", "list"]);
    assert!(
        zones.contains("Migrating to") && zones.contains("mldsa44-ed25519"),
        "{zones}"
    );
    let [current, mldsa44_ca] = <[PublicKey; 2]>::try_from(env.ca_keys("prod")).unwrap();
    assert_eq!(current, ed25519_ca);
    assert_eq!(mldsa44_ca.algorithm(), Algorithm::MlDsa44Ed25519);
    env.refresh("host-pq", &["prod"]);
    env.refresh("host-stock", &["prod"]);
    assert_eq!(env.trusted_key_count("host-pq"), 2);
    env.assert_login("host-pq", "alice", "v1");
    env.assert_login("host-stock", "alice", "v1");
    let during = env.certify("ed25519", "prod", "during");
    assert_signed_by(&during, &ed25519_ca);
    env.assert_login("host-stock", "alice", "during");

    // Finish: new certificates use mldsa44-ed25519.
    env.admin(&["admin", "zone", "migrate", "finish", "prod"]);
    assert_eq!(env.ca_keys("prod"), std::slice::from_ref(&mldsa44_ca));
    let v2 = env.certify("ed25519", "prod", "v2");
    let v2_mldsa44 = env.certify("mldsa44", "prod", "v2-mldsa44");
    assert_signed_by(&v2, &mldsa44_ca);
    assert_signed_by(&v2_mldsa44, &mldsa44_ca);
    // host-pq still trusts both keys until it refreshes.
    env.assert_login("host-pq", "alice", "v1");
    env.assert_login("host-pq", "alice", "v2");
    env.assert_login("host-pq", "alice", "v2-mldsa44");
    // OpenSSH 10.0 cannot verify mldsa44-ed25519 CA signatures.
    env.assert_denied("host-stock", "alice", "v2");

    // Hosts drop the retired ed25519 key when they refresh.
    env.refresh("host-pq", &["prod"]);
    assert_eq!(env.trusted_key_count("host-pq"), 1);
    env.assert_denied("host-pq", "alice", "v1");
    env.assert_login("host-pq", "alice", "v2");

    // Abort mldsa44-ed25519 -> mldsa87-p384: nothing changes.
    let before = env.trusted_keys("host-pq");
    env.admin(&[
        "admin",
        "zone",
        "migrate",
        "start",
        "prod",
        "--algorithm",
        "mldsa87-p384",
    ]);
    let keys = env.ca_keys("prod");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[1].algorithm(), Algorithm::MlDsa87P384);
    env.refresh("host-pq", &["prod"]);
    assert_eq!(env.trusted_key_count("host-pq"), 2);
    env.admin(&["admin", "zone", "migrate", "abort", "prod"]);
    assert_eq!(env.ca_keys("prod"), std::slice::from_ref(&mldsa44_ca));
    env.refresh("host-pq", &["prod"]);
    assert_eq!(env.trusted_keys("host-pq"), before);
    let after_abort = env.certify("ed25519", "prod", "after-abort");
    assert_signed_by(&after_abort, &mldsa44_ca);
    env.assert_login("host-pq", "alice", "after-abort");

    // mldsa44-ed25519 -> mldsa87-p384, with an mldsa87-p384 user key too.
    env.admin(&[
        "admin",
        "zone",
        "migrate",
        "start",
        "prod",
        "--algorithm",
        "mldsa87-p384",
    ]);
    let [_, mldsa87_ca] = <[PublicKey; 2]>::try_from(env.ca_keys("prod")).unwrap();
    assert_eq!(mldsa87_ca.algorithm(), Algorithm::MlDsa87P384);
    env.refresh("host-pq", &["prod"]);
    env.admin(&["admin", "zone", "migrate", "finish", "prod"]);
    let v3_mldsa87 = env.certify("mldsa87", "prod", "v3-mldsa87");
    let v3 = env.certify("ed25519", "prod", "v3");
    assert_signed_by(&v3_mldsa87, &mldsa87_ca);
    assert_signed_by(&v3, &mldsa87_ca);
    env.assert_login("host-pq", "alice", "v3");
    env.assert_login("host-pq", "alice", "v3-mldsa87");
    env.assert_login("host-pq", "alice", "v2");
    env.refresh("host-pq", &["prod"]);
    env.assert_denied("host-pq", "alice", "v2");
    env.assert_login("host-pq", "alice", "v3");
}
