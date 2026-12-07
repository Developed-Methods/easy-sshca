//! Docker integration tests: the CA server, the CLI and real SSH hosts.
//!
//! Each test starts its own containers on its own Docker network with
//! [testcontainers], and they are removed when the test ends:
//!
//! - `ca` runs the server (`ca-entrypoint.sh`).
//! - `client` runs the admin and user CLI and the SSH client.
//! - `host-pq` runs an OpenSSH development build with ed25519,
//!   mldsa44-ed25519 and mldsa87-p384, which sshd_config enables.
//! - `host-pq-default` runs the same build with OpenSSH's default
//!   algorithms, which leave out mldsa87-p384.
//! - `host-stock` runs Debian's OpenSSH 10.0, with no composite algorithms.
//!
//! The images hold OpenSSH and the scripts in `tests/docker`; every container
//! gets the `easy-sshca` binary Cargo built for this test run. Hosts fetch
//! their TrustedUserCAKeys from the CA's ca.pub endpoint (`refresh-ca.sh`),
//! and the client logs in with certificates from the CLI.
//!
//! The tests need Docker, so they are ignored by default:
//!
//! ```sh
//! cargo test --test docker -- --ignored
//! ```
//!
//! Set `TESTCONTAINERS_COMMAND=keep` to leave the containers running
//! afterwards.

use easy_sshca::{
    config::ClientConfig,
    signing::{self, Algorithm, PublicKey},
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::OnceLock,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use testcontainers::{
    Container, CopyTargetOptions, GenericBuildableImage, GenericImage, Healthcheck, ImageExt,
    core::{BuildImageOptions, CmdWaitFor, ExecCommand, WaitFor},
    runners::{SyncBuilder, SyncRunner},
};

const DOCKER_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/docker");
const EASY_SSHCA: &str = env!("CARGO_BIN_EXE_easy-sshca");
const ADMIN_CONFIG: &str = "/root/admin.yaml";
const ALICE_CONFIG: &str = "/root/alice.yaml";
const SCRIPTS: [&str; 3] = ["ca-entrypoint.sh", "host-entrypoint.sh", "refresh-ca.sh"];

/// The SSH hosts a test can start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Host {
    /// OpenSSH development build with mldsa87-p384 enabled.
    Pq,
    /// OpenSSH development build with its default algorithms.
    PqDefault,
    /// Debian's OpenSSH 10.0.
    Stock,
}

impl Host {
    fn role(self) -> &'static str {
        match self {
            Self::Pq => "host-pq",
            Self::PqDefault => "host-pq-default",
            Self::Stock => "host-stock",
        }
    }
}

/// Build an image from a Dockerfile in tests/docker and the given files. The
/// tag is a hash of their contents, so an unchanged image is not rebuilt.
fn build_image(name: &str, dockerfile: &str, files: &[&str]) -> (String, String) {
    let dir = Path::new(DOCKER_DIR);
    let mut hash = Sha256::new();
    for file in std::iter::once(dockerfile).chain(files.iter().copied()) {
        let contents = std::fs::read(dir.join(file)).unwrap();
        hash.update(file.as_bytes());
        hash.update((contents.len() as u64).to_le_bytes());
        hash.update(&contents);
    }
    let tag = hex::encode(&hash.finalize()[..8]);
    let mut image = GenericBuildableImage::new(name, &tag).with_dockerfile(dir.join(dockerfile));
    for file in files {
        image = image.with_file(dir.join(file), *file);
    }
    if let Err(error) = image.build_image_with(BuildImageOptions::new().with_skip_if_exists(true)) {
        panic!("building {name}:{tag} from {dockerfile}: {error}");
    }
    (name.to_string(), tag)
}

struct Images {
    dev: (String, String),
    debian: (String, String),
}

/// Build the images once for every test in this run.
fn images() -> &'static Images {
    static IMAGES: OnceLock<Images> = OnceLock::new();
    IMAGES.get_or_init(|| {
        let mut dev_files = vec!["ssh_config"];
        dev_files.extend(SCRIPTS);
        Images {
            dev: build_image(
                "easy-sshca-it-openssh-dev",
                "openssh-dev.Dockerfile",
                &dev_files,
            ),
            debian: build_image(
                "easy-sshca-it-openssh-debian",
                "openssh-debian.Dockerfile",
                &SCRIPTS[1..],
            ),
        }
    })
}

fn image((name, tag): &(String, String)) -> GenericImage {
    GenericImage::new(name.as_str(), tag.as_str())
}

/// Run a command to completion: stdout on success, otherwise the exit code,
/// stdout and stderr.
fn exec(container: &Container<GenericImage>, args: &[&str]) -> Result<String, String> {
    let command =
        ExecCommand::new(args.iter().copied()).with_cmd_ready_condition(CmdWaitFor::exit());
    let mut result = container
        .exec(command)
        .unwrap_or_else(|error| panic!("cannot run {args:?}: {error}"));
    let stdout = String::from_utf8_lossy(&result.stdout_to_vec().unwrap()).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr_to_vec().unwrap()).into_owned();
    match result.exit_code().unwrap() {
        Some(0) => Ok(stdout),
        code => Err(format!("exit code {code:?}\n{stdout}{stderr}")),
    }
}

/// The last lines of a container's output.
fn logs(container: &Container<GenericImage>) -> String {
    let mut output = container.stdout_to_vec().unwrap_or_default();
    output.extend(container.stderr_to_vec().unwrap_or_default());
    let output = String::from_utf8_lossy(&output);
    let lines: Vec<&str> = output.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

#[track_caller]
fn assert_fails<T: std::fmt::Debug>(result: Result<T, String>, pattern: &str) -> String {
    match result {
        Ok(output) => panic!("expected a failure with {pattern:?}, got: {output:?}"),
        Err(error) => {
            assert!(
                error.contains(pattern),
                "expected {pattern:?} in the error: {error}"
            );
            error
        }
    }
}

#[track_caller]
fn assert_signed_by(certificate: &str, ca: &PublicKey) {
    if let Err(error) = signing::verify_certificate(ca, certificate) {
        panic!("certificate is not signed by {ca:?}: {error:?}");
    }
}

/// The `result` of a `--json` reply.
#[track_caller]
fn json_result(output: &str) -> serde_json::Value {
    let mut reply: serde_json::Value =
        serde_json::from_str(output).unwrap_or_else(|error| panic!("{error}: {output}"));
    assert_eq!(reply["version"], 1, "{output}");
    reply["result"].take()
}

/// The TOTP code for a 30-second step.
fn totp_code(secret: &str, step: u64) -> String {
    let secret = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret)
        .expect("TOTP secret is not Base32");
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &secret, step * 30)
}

fn totp_step() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30
}

/// One test's containers. Dropping it removes them and their network, after
/// printing their logs if the test failed.
struct Environment {
    ca_host: String,
    ca: Container<GenericImage>,
    client: Container<GenericImage>,
    hosts: Vec<(Host, String, Container<GenericImage>)>,
}

impl Environment {
    /// Start the CA, the client and the given hosts, unlock the CA and create
    /// the user alice.
    fn start(test: &str, hosts: &[Host]) -> Self {
        let images = images();
        let prefix = format!("easy-sshca-it-{test}-{}", std::process::id());
        let ca_host = format!("{prefix}-ca");
        let binary = || {
            (
                CopyTargetOptions::new("/usr/local/bin/easy-sshca").with_mode(0o755),
                Path::new(EASY_SSHCA),
            )
        };

        let (target, source) = binary();
        let ca = image(&images.dev)
            .with_wait_for(WaitFor::healthcheck())
            .with_cmd(["ca-entrypoint.sh"])
            .with_network(&prefix)
            .with_container_name(&ca_host)
            .with_env_var("CA_HOST", &ca_host)
            // The server locks all of its memory.
            .with_ulimit("memlock", -1, Some(-1))
            .with_copy_to(target, source)
            .with_health_check(
                Healthcheck::cmd_shell("curl -fsSk https://localhost:9444/health/live")
                    .with_interval(Duration::from_millis(500))
                    .with_timeout(Duration::from_secs(2))
                    .with_retries(60),
            )
            .with_startup_timeout(Duration::from_secs(60))
            .start()
            .unwrap_or_else(|error| panic!("starting {ca_host}: {error}"));

        // The CA created the admin configuration, which pins its TLS
        // certificate. The client gets the configuration and hosts get the
        // certificate; hosts never see the CA's state.
        let admin_yaml = exec(&ca, &["cat", "/state/ca/admin.yaml"]).unwrap();
        let tls_pem = {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("admin.yaml");
            easy_sshca::config::exclusive(&path, admin_yaml.as_bytes(), 0o600).unwrap();
            ClientConfig::load(&path)
                .unwrap()
                .tls_ca_pem
                .clone()
                .expect("admin.yaml has no tls_ca_pem")
        };

        let (target, source) = binary();
        let client = image(&images.dev)
            .with_cmd(["sleep", "infinity"])
            .with_network(&prefix)
            .with_container_name(format!("{prefix}-client"))
            .with_working_dir("/root")
            .with_copy_to(target, source)
            .with_copy_to(
                CopyTargetOptions::new(ADMIN_CONFIG).with_mode(0o600),
                admin_yaml.into_bytes(),
            )
            .start()
            .unwrap_or_else(|error| panic!("starting the client: {error}"));

        let hosts = hosts
            .iter()
            .map(|&host| {
                let name = format!("{prefix}-{}", host.role());
                let base = match host {
                    Host::Pq | Host::PqDefault => &images.dev,
                    Host::Stock => &images.debian,
                };
                let mut request = image(base)
                    .with_wait_for(WaitFor::message_on_stderr("Server listening on"))
                    .with_cmd(["host-entrypoint.sh"])
                    .with_network(&prefix)
                    .with_container_name(&name)
                    .with_env_var("CA_HOST", &ca_host)
                    .with_copy_to(
                        CopyTargetOptions::new("/ca-public/tls.pem").with_mode(0o644),
                        tls_pem.clone().into_bytes(),
                    )
                    .with_startup_timeout(Duration::from_secs(60));
                if host == Host::Pq {
                    request = request.with_env_var("ENABLE_MLDSA87_P384", "1");
                }
                let container = request
                    .start()
                    .unwrap_or_else(|error| panic!("starting {name}: {error}"));
                (host, name, container)
            })
            .collect();

        let environment = Self {
            ca_host,
            ca,
            client,
            hosts,
        };
        environment.admin(&["server", "unlock"]);
        environment.admin(&["admin", "user", "add", "alice", "--max-duration", "1d"]);
        environment
    }

    fn host(&self, host: Host) -> (&str, &Container<GenericImage>) {
        self.hosts
            .iter()
            .find(|(candidate, ..)| *candidate == host)
            .map(|(_, name, container)| (name.as_str(), container))
            .unwrap_or_else(|| panic!("{host:?} was not started"))
    }

    /// Run a command in the client container; it must succeed.
    #[track_caller]
    fn client(&self, args: &[&str]) -> String {
        exec(&self.client, args).unwrap_or_else(|error| panic!("client {args:?}: {error}"))
    }

    fn try_admin(&self, args: &[&str]) -> Result<String, String> {
        let mut command = vec!["easy-sshca", "--config", ADMIN_CONFIG];
        command.extend_from_slice(args);
        exec(&self.client, &command)
    }

    #[track_caller]
    fn admin(&self, args: &[&str]) -> String {
        self.try_admin(args)
            .unwrap_or_else(|error| panic!("admin {args:?}: {error}"))
    }

    fn try_alice(&self, args: &[&str]) -> Result<String, String> {
        let mut command = vec!["easy-sshca", "--config", ALICE_CONFIG];
        command.extend_from_slice(args);
        exec(&self.client, &command)
    }

    /// Run `easy-sshca` as alice with a TOTP code on stdin.
    fn alice_with_totp(&self, code: &str, args: &[&str]) -> Result<String, String> {
        let script =
            format!("printf %s \"$0\" | easy-sshca --config {ALICE_CONFIG} \"$@\" --totp-stdin");
        let mut command = vec!["sh", "-c", &script, code];
        command.extend_from_slice(args);
        exec(&self.client, &command)
    }

    /// Give alice a fresh access token. The server allows 10 certificates
    /// per minute per token, so each group of scenarios uses its own token.
    fn new_token(&self, name: &str, max_duration: &str) {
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
            max_duration,
            "-o",
            ALICE_CONFIG,
        ]);
    }

    /// Create a zone and grant alice access to it.
    fn add_zone(&self, zone: &str, algorithm: Algorithm, max_duration: &str) {
        self.admin(&[
            "admin",
            "zone",
            "add",
            zone,
            "--algorithm",
            algorithm.name(),
            "--max-duration",
            max_duration,
        ]);
        self.admin(&["admin", "user", "zone", "grant", "alice", zone]);
    }

    fn ca_pub(&self, zone: &str) -> Result<String, String> {
        let url = format!("https://{}:9444/zones/{zone}/ca.pub", self.ca_host);
        exec(&self.client, &["curl", "-fsSk", &url])
    }

    /// The CA keys the server publishes for a zone, current key first.
    #[track_caller]
    fn ca_keys(&self, zone: &str) -> Vec<PublicKey> {
        self.ca_pub(zone)
            .unwrap_or_else(|error| panic!("ca.pub for {zone}: {error}"))
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| PublicKey::from_openssh(line).unwrap())
            .collect()
    }

    /// The host replaces its trusted CA keys with the zones' published keys.
    #[track_caller]
    fn refresh(&self, host: Host, zones: &[&str]) {
        let mut command = vec!["refresh-ca.sh"];
        command.extend_from_slice(zones);
        if let Err(error) = exec(self.host(host).1, &command) {
            panic!("refreshing {host:?}: {error}");
        }
    }

    fn trusted_keys(&self, host: Host) -> String {
        exec(self.host(host).1, &["cat", "/etc/ssh/trusted_user_ca_keys"]).unwrap()
    }

    fn trusted_key_count(&self, host: Host) -> usize {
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
            "gen-key",
            "--type",
            algorithm.name(),
            "--file",
            &file,
        ]);
    }

    /// Certify /root/keys/KEY.pub as alice, returning the `--json` result.
    fn sign(&self, key: &str, zone: &str, duration: &str) -> Result<serde_json::Value, String> {
        let file = format!("/root/keys/{key}.pub");
        self.try_alice(&[
            "--json",
            "sign",
            zone,
            "--file",
            &file,
            "--duration",
            duration,
            "--force",
        ])
        .map(|output| json_result(&output))
    }

    /// The certificate of /root/keys/KEY, saved as NAME so a login with NAME
    /// always presents it.
    #[track_caller]
    fn save_certificate(&self, key: &str, name: &str) -> String {
        let script = format!(
            "mkdir -p -m 700 /root/certs/{name} \
             && cp /root/keys/{key} /root/certs/{name}/id \
             && cp /root/keys/{key}.pub /root/certs/{name}/id.pub \
             && cp /root/keys/{key}-cert.pub /root/certs/{name}/id-cert.pub"
        );
        self.client(&["sh", "-c", &script]);
        self.client(&["cat", &format!("/root/certs/{name}/id-cert.pub")])
    }

    /// Certify KEY for an hour and save it as NAME. Returns the certificate.
    #[track_caller]
    fn certify(&self, key: &str, zone: &str, name: &str) -> String {
        self.certify_for(key, zone, "1h", name)
    }

    #[track_caller]
    fn certify_for(&self, key: &str, zone: &str, duration: &str, name: &str) -> String {
        if let Err(error) = self.sign(key, zone, duration) {
            panic!("signing {key} for {zone}: {error}");
        }
        self.save_certificate(key, name)
    }

    fn login(&self, host: Host, user: &str, certificate: &str) -> Result<String, String> {
        let key = format!("/root/certs/{certificate}/id");
        let target = format!("{user}@{}", self.host(host).0);
        exec(&self.client, &["ssh", "-i", &key, &target, "whoami"])
    }

    #[track_caller]
    fn assert_login(&self, host: Host, user: &str, certificate: &str) {
        match self.login(host, user, certificate) {
            Ok(output) if output.trim() == user => {}
            other => panic!("{certificate} could not log in to {host:?} as {user}: {other:?}"),
        }
    }

    /// The login is refused by sshd, not failed for another reason such as a
    /// dead host.
    #[track_caller]
    fn assert_denied(&self, host: Host, user: &str, certificate: &str) {
        match self.login(host, user, certificate) {
            Err(error) if error.contains("Permission denied (publickey)") => {}
            other => panic!("{certificate} was not refused by {host:?} as {user}: {other:?}"),
        }
    }

    /// Stop and start the CA container. The server comes back locked.
    fn restart_ca(&self) {
        self.ca.stop().expect("stopping the CA");
        self.ca.start().expect("starting the CA");
        let url = format!("https://{}:9444/health/live", self.ca_host);
        for _ in 0..120 {
            if exec(&self.client, &["curl", "-fsSk", &url]).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
        panic!("the CA did not come back:\n{}", logs(&self.ca));
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("--- {} ---\n{}", self.ca_host, logs(&self.ca));
            for (_, name, container) in &self.hosts {
                eprintln!("--- {name} ---\n{}", logs(container));
            }
        }
    }
}

/// Sign each key type and log in to every kind of host; hosts and the CA
/// enforce principals, trust, grants and expiry.
#[test]
#[ignore = "requires Docker"]
fn signing_and_login() {
    let env = Environment::start("login", &[Host::Pq, Host::PqDefault, Host::Stock]);
    env.new_token("login", "1d");
    env.add_zone("ed", Algorithm::Ed25519, "1d");
    let all_hosts = [Host::Pq, Host::PqDefault, Host::Stock];
    for host in all_hosts {
        env.refresh(host, &["ed"]);
    }
    let [ca] = <[PublicKey; 1]>::try_from(env.ca_keys("ed")).unwrap();
    assert_eq!(ca.algorithm(), Algorithm::Ed25519);

    // Each user key type, certified by an ed25519 CA. OpenSSH 10.0 has none
    // of the composite types, and mldsa87-p384 needs to be enabled.
    for algorithm in Algorithm::ALL {
        env.gen_key(algorithm.name(), algorithm);
        let certificate = env.certify(algorithm.name(), "ed", algorithm.name());
        assert_signed_by(&certificate, &ca);
    }
    for host in all_hosts {
        env.assert_login(host, "alice", "ed25519");
    }
    env.assert_login(Host::Pq, "alice", "mldsa44-ed25519");
    env.assert_login(Host::PqDefault, "alice", "mldsa44-ed25519");
    env.assert_denied(Host::Stock, "alice", "mldsa44-ed25519");
    env.assert_login(Host::Pq, "alice", "mldsa87-p384");
    env.assert_denied(Host::PqDefault, "alice", "mldsa87-p384");
    env.assert_denied(Host::Stock, "alice", "mldsa87-p384");

    // The certificate principal is enforced.
    env.assert_denied(Host::Pq, "bob", "ed25519");
    env.assert_denied(Host::Stock, "bob", "ed25519");

    // Hosts only accept CAs they trust.
    env.refresh(Host::Stock, &[]);
    env.assert_denied(Host::Stock, "alice", "ed25519");
    env.refresh(Host::Stock, &["ed"]);
    env.assert_login(Host::Stock, "alice", "ed25519");

    // Zone grants are enforced.
    env.admin(&["admin", "zone", "add", "restricted", "--max-duration", "1d"]);
    assert_fails(env.sign("ed25519", "restricted", "1h"), "\"ACCESS_DENIED\"");

    // Certificates expire.
    env.certify_for("ed25519", "ed", "5s", "short");
    env.assert_login(Host::Pq, "alice", "short");
    thread::sleep(Duration::from_secs(7));
    env.assert_denied(Host::Pq, "alice", "short");
}

/// A CA's key algorithm decides which hosts accept its certificates, and an
/// existing ssh-keygen CA can be imported.
#[test]
#[ignore = "requires Docker"]
fn ca_algorithms_and_import() {
    let env = Environment::start("ca-types", &[Host::Pq, Host::PqDefault, Host::Stock]);
    env.new_token("ca-types", "1d");
    env.gen_key("ed25519", Algorithm::Ed25519);
    let all_hosts = [Host::Pq, Host::PqDefault, Host::Stock];

    // OpenSSH 10.0 cannot verify composite CA signatures, and OpenSSH's
    // defaults leave out mldsa87-p384 CAs.
    for algorithm in Algorithm::ALL {
        let zone = algorithm.name();
        env.add_zone(zone, algorithm, "1d");
        let [ca] = <[PublicKey; 1]>::try_from(env.ca_keys(zone)).unwrap();
        assert_eq!(ca.algorithm(), algorithm);
        let certificate = env.certify("ed25519", zone, zone);
        assert_signed_by(&certificate, &ca);
        for host in all_hosts {
            env.refresh(host, &[zone]);
        }
        env.assert_login(Host::Pq, "alice", zone);
        match algorithm {
            Algorithm::Ed25519 => {
                env.assert_login(Host::PqDefault, "alice", zone);
                env.assert_login(Host::Stock, "alice", zone);
            }
            Algorithm::MlDsa44Ed25519 => {
                env.assert_login(Host::PqDefault, "alice", zone);
                env.assert_denied(Host::Stock, "alice", zone);
            }
            Algorithm::MlDsa87P384 => {
                env.assert_denied(Host::PqDefault, "alice", zone);
                env.assert_denied(Host::Stock, "alice", zone);
            }
        }
    }

    // A host can trust several zones at once.
    env.refresh(Host::Pq, &["ed25519", "mldsa44-ed25519", "mldsa87-p384"]);
    assert_eq!(env.trusted_key_count(Host::Pq), 3);
    for algorithm in Algorithm::ALL {
        env.assert_login(Host::Pq, "alice", algorithm.name());
    }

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
    env.refresh(Host::Stock, &["imported"]);
    let certificate = env.certify("ed25519", "imported", "imported");
    assert_signed_by(&certificate, &imported);
    env.assert_login(Host::Stock, "alice", "imported");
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
}

/// Certificate lifetimes are the smallest of the requested duration and the
/// zone, user and access token limits.
#[test]
#[ignore = "requires Docker"]
fn duration_limits() {
    let env = Environment::start("durations", &[]);
    env.gen_key("ed25519", Algorithm::Ed25519);
    env.add_zone("short", Algorithm::Ed25519, "1h");
    env.add_zone("long", Algorithm::Ed25519, "1d");
    let effective = |zone: &str, duration: &str| {
        let result = env
            .sign("ed25519", zone, duration)
            .unwrap_or_else(|error| panic!("signing for {zone}: {error}"));
        result["effective_duration"].as_u64().unwrap()
    };

    env.new_token("long", "1d");
    assert_eq!(effective("long", "2h"), 2 * 3600);
    assert_eq!(effective("long", "1d"), 86400);
    assert_eq!(effective("long", "30d"), 86400, "zone and user limit");
    assert_eq!(effective("short", "1d"), 3600, "zone limit");

    env.new_token("ten-minutes", "10m");
    assert_eq!(effective("long", "1h"), 600, "token limit");
    assert_eq!(effective("short", "1m"), 60);

    env.admin(&["admin", "user", "update", "alice", "--max-duration", "5m"]);
    assert_eq!(effective("long", "1h"), 300, "user limit");

    env.admin(&["admin", "zone", "update", "short", "--max-duration", "2m"]);
    assert_eq!(effective("short", "1h"), 120, "updated zone limit");
}

/// Access tokens, users and zones can be withdrawn, and a restarted CA signs
/// nothing until it is unlocked.
#[test]
#[ignore = "requires Docker"]
fn revocation_and_restart() {
    let env = Environment::start("revocation", &[Host::Pq]);
    env.new_token("first", "1d");
    env.gen_key("ed25519", Algorithm::Ed25519);
    env.add_zone("prod", Algorithm::Ed25519, "1d");
    env.add_zone("other", Algorithm::Ed25519, "1d");
    env.refresh(Host::Pq, &["prod"]);
    env.certify("ed25519", "prod", "before");
    env.assert_login(Host::Pq, "alice", "before");

    // A removed access token can no longer sign.
    env.admin(&[
        "admin",
        "access-token",
        "remove",
        "--user",
        "alice",
        "--name",
        "first",
    ]);
    assert_fails(env.sign("ed25519", "prod", "1h"), "\"INVALID_CREDENTIAL\"");
    env.new_token("second", "1d");
    env.sign("ed25519", "prod", "1h").unwrap();

    // A deactivated user can no longer sign until reactivated.
    env.admin(&["admin", "user", "update", "alice", "--active", "false"]);
    assert_fails(env.sign("ed25519", "prod", "1h"), "\"INVALID_CREDENTIAL\"");
    env.admin(&["admin", "user", "update", "alice", "--active", "true"]);
    env.sign("ed25519", "prod", "1h").unwrap();

    // A deactivated zone signs nothing until reactivated.
    env.admin(&["admin", "zone", "update", "prod", "--active", "false"]);
    assert_fails(env.sign("ed25519", "prod", "1h"), "\"ACCESS_DENIED\"");
    env.sign("ed25519", "other", "1h").unwrap();
    env.admin(&["admin", "zone", "update", "prod", "--active", "true"]);
    env.sign("ed25519", "prod", "1h").unwrap();

    // A revoked grant stops signing for that zone only.
    env.admin(&["admin", "user", "zone", "revoke", "alice", "other"]);
    assert_fails(env.sign("ed25519", "other", "1h"), "\"ACCESS_DENIED\"");

    // A removed zone signs nothing and no longer publishes its CA key.
    env.admin(&["admin", "zone", "remove", "other"]);
    assert_fails(env.sign("ed25519", "other", "1h"), "\"ACCESS_DENIED\"");
    assert_fails(env.ca_pub("other"), "404");
    assert_eq!(env.ca_keys("prod").len(), 1);

    // A restarted CA stays locked until it is unlocked: it signs nothing and
    // publishes no CA keys. Certificates it issued before still work, since
    // hosts already have the CA key.
    env.new_token("third", "1d");
    env.restart_ca();
    assert_fails(env.sign("ed25519", "prod", "1h"), "\"LOCKED\"");
    assert_fails(env.ca_pub("prod"), "503");
    env.assert_login(Host::Pq, "alice", "before");
    env.admin(&["server", "unlock"]);
    env.certify("ed25519", "prod", "after-restart");
    env.assert_login(Host::Pq, "alice", "after-restart");
}

/// A user enrolled in TOTP needs a fresh code for every certificate.
#[test]
#[ignore = "requires Docker"]
fn totp_protected_signing() {
    let env = Environment::start("totp", &[Host::Pq]);
    env.new_token("totp", "1d");
    env.gen_key("ed25519", Algorithm::Ed25519);
    env.add_zone("prod", Algorithm::Ed25519, "1d");
    env.refresh(Host::Pq, &["prod"]);

    let enrollment = json_result(&env.try_alice(&["--json", "totp", "enroll"]).unwrap());
    let secret = enrollment["secret"].as_str().expect("no TOTP secret");
    assert!(
        enrollment["otpauth_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("otpauth://totp/")),
        "{enrollment}"
    );
    // Enrollment is not complete until confirmed, so signing still works
    // without a code.
    env.sign("ed25519", "prod", "1h").unwrap();
    assert_fails(
        env.alice_with_totp("000000", &["totp", "confirm"]),
        "invalid",
    );
    let step = totp_step();
    env.alice_with_totp(&totp_code(secret, step), &["totp", "confirm"])
        .unwrap();

    let sign = [
        "sign",
        "prod",
        "--file",
        "/root/keys/ed25519.pub",
        "--duration",
        "1h",
        "--force",
    ];
    // A code is required, must be right, and is only accepted once. The
    // server accepts the next step's code, and a used step cannot be reused.
    assert_fails(env.alice_with_totp("", &sign), "TOTP");
    assert_fails(env.alice_with_totp("123", &sign), "invalid");
    let wrong = (totp_code(secret, step + 1).parse::<u32>().unwrap() + 1) % 1_000_000;
    assert_fails(
        env.alice_with_totp(&format!("{wrong:06}"), &sign),
        "invalid",
    );
    let next = totp_code(secret, step + 1);
    env.alice_with_totp(&next, &sign).unwrap();
    assert_fails(env.alice_with_totp(&next, &sign), "replayed");
    assert_fails(
        env.alice_with_totp(&totp_code(secret, step), &sign),
        "replayed",
    );
    env.save_certificate("ed25519", "totp");
    env.assert_login(Host::Pq, "alice", "totp");

    // Only an administrator can reset TOTP.
    assert_fails(
        env.try_alice(&["--json", "totp", "enroll"]),
        "\"TOTP_ENROLLED\"",
    );
    env.admin(&["admin", "user", "totp", "clear", "alice"]);
    env.sign("ed25519", "prod", "1h").unwrap();
}

/// Move a zone from ed25519 to mldsa44-ed25519 and then to mldsa87-p384,
/// with an aborted migration in between. Hosts that refresh keep working
/// throughout; hosts that cannot verify the new CA stop accepting new
/// certificates.
#[test]
#[ignore = "requires Docker"]
fn ca_migration() {
    let env = Environment::start("migration", &[Host::Pq, Host::PqDefault, Host::Stock]);
    env.new_token("migration", "1d");
    let all_hosts = [Host::Pq, Host::PqDefault, Host::Stock];

    // An ed25519 zone with logins on every host.
    env.add_zone("prod", Algorithm::Ed25519, "1d");
    env.gen_key("ed25519", Algorithm::Ed25519);
    env.gen_key("mldsa44", Algorithm::MlDsa44Ed25519);
    env.gen_key("mldsa87", Algorithm::MlDsa87P384);
    for host in all_hosts {
        env.refresh(host, &["prod"]);
    }
    let v1 = env.certify("ed25519", "prod", "v1");
    let [ed25519_ca] = <[PublicKey; 1]>::try_from(env.ca_keys("prod")).unwrap();
    assert_eq!(ed25519_ca.algorithm(), Algorithm::Ed25519);
    assert_signed_by(&v1, &ed25519_ca);
    for host in all_hosts {
        env.assert_login(host, "alice", "v1");
    }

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
    for host in all_hosts {
        env.refresh(host, &["prod"]);
        assert_eq!(env.trusted_key_count(host), 2);
        env.assert_login(host, "alice", "v1");
    }
    let during = env.certify("ed25519", "prod", "during");
    assert_signed_by(&during, &ed25519_ca);
    env.assert_login(Host::Stock, "alice", "during");

    // Finish: new certificates use mldsa44-ed25519.
    env.admin(&["admin", "zone", "migrate", "finish", "prod"]);
    assert_eq!(env.ca_keys("prod"), std::slice::from_ref(&mldsa44_ca));
    let v2 = env.certify("ed25519", "prod", "v2");
    let v2_mldsa44 = env.certify("mldsa44", "prod", "v2-mldsa44");
    let v2_mldsa87 = env.certify("mldsa87", "prod", "v2-mldsa87");
    for certificate in [&v2, &v2_mldsa44, &v2_mldsa87] {
        assert_signed_by(certificate, &mldsa44_ca);
    }
    // Hosts still trust both keys until they refresh.
    for host in [Host::Pq, Host::PqDefault] {
        env.assert_login(host, "alice", "v1");
        env.assert_login(host, "alice", "v2");
        env.assert_login(host, "alice", "v2-mldsa44");
    }
    env.assert_login(Host::Pq, "alice", "v2-mldsa87");
    // OpenSSH's defaults leave out mldsa87-p384 user keys.
    env.assert_denied(Host::PqDefault, "alice", "v2-mldsa87");
    // OpenSSH 10.0 cannot verify mldsa44-ed25519 CA signatures.
    env.assert_login(Host::Stock, "alice", "v1");
    env.assert_denied(Host::Stock, "alice", "v2");

    // Hosts drop the retired ed25519 key when they refresh.
    for host in [Host::Pq, Host::PqDefault] {
        env.refresh(host, &["prod"]);
        assert_eq!(env.trusted_key_count(host), 1);
        env.assert_denied(host, "alice", "v1");
        env.assert_login(host, "alice", "v2");
    }

    // Abort mldsa44-ed25519 -> mldsa87-p384: nothing changes.
    let before = env.trusted_keys(Host::Pq);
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
    env.refresh(Host::Pq, &["prod"]);
    assert_eq!(env.trusted_key_count(Host::Pq), 2);
    assert_fails(
        env.try_admin(&["admin", "zone", "migrate", "start", "prod"]),
        "pending CA key",
    );
    env.admin(&["admin", "zone", "migrate", "abort", "prod"]);
    assert_fails(
        env.try_admin(&["admin", "zone", "migrate", "finish", "prod"]),
        "no pending CA key",
    );
    assert_eq!(env.ca_keys("prod"), std::slice::from_ref(&mldsa44_ca));
    env.refresh(Host::Pq, &["prod"]);
    assert_eq!(env.trusted_keys(Host::Pq), before);
    let after_abort = env.certify("ed25519", "prod", "after-abort");
    assert_signed_by(&after_abort, &mldsa44_ca);
    env.assert_login(Host::Pq, "alice", "after-abort");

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
    for host in [Host::Pq, Host::PqDefault] {
        env.refresh(host, &["prod"]);
    }
    env.admin(&["admin", "zone", "migrate", "finish", "prod"]);
    let v3_mldsa87 = env.certify("mldsa87", "prod", "v3-mldsa87");
    let v3 = env.certify("ed25519", "prod", "v3");
    assert_signed_by(&v3_mldsa87, &mldsa87_ca);
    assert_signed_by(&v3, &mldsa87_ca);
    env.assert_login(Host::Pq, "alice", "v3");
    env.assert_login(Host::Pq, "alice", "v3-mldsa87");
    env.assert_login(Host::Pq, "alice", "v2");
    // A host must enable mldsa87-p384 to accept the new CA. It keeps
    // accepting mldsa44-ed25519 certificates until it refreshes.
    env.assert_denied(Host::PqDefault, "alice", "v3");
    env.assert_login(Host::PqDefault, "alice", "v2");
    env.refresh(Host::Pq, &["prod"]);
    env.assert_denied(Host::Pq, "alice", "v2");
    env.assert_login(Host::Pq, "alice", "v3");
}
