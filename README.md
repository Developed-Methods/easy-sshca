# easy-sshca

An SSH certificate authority with a server, admin CLI, and client in one executable.

The client and admin CLI support Linux and macOS. Running the server requires Linux for process-wide memory locking.

Build and install with Rust, a C compiler, make, and Perl:

```sh
cargo install --path . --locked
```

## For users

Your administrator sends you a client configuration file. It contains your access token, so treat it as a secret.

### 1. Save the configuration

Save the file as `~/.config/easy-sshca/config.yaml`:

```sh
mkdir -p -m 700 ~/.config/easy-sshca
mv ~/alice.yaml ~/.config/easy-sshca/config.yaml
chmod 600 ~/.config/easy-sshca/config.yaml
```

easy-sshca reads this path by default. It refuses to read the file if other users can read or write it.

Note: to keep the file somewhere else, pass `--config PATH` to every command.

For CI, pipe a decrypted YAML or JSON configuration through stdin:

```sh
sops decrypt client.enc.yaml | easy-sshca --config - sign --force
```

`--config -` also works with server configurations. Relative paths resolve from the current working directory.
Input is limited to 1 MiB. The CLI does not save the supplied configuration.
Commands that rewrite configuration (`configure`, `rotate-token`, and `admin key rotate-admin`) require a file path.
Do not combine `--config -` with other stdin inputs, including `--totp-stdin`, `--secret-stdin`, or private-key imports from stdin.

### 2. Generate an SSH key

The CA signs `ed25519`, `mldsa44-ed25519` and `mldsa87-p384` keys. If you already have one, skip this step and use it.

To make a new key:

```sh
easy-sshca gen-key
```

This writes the private key to `~/.ssh/id_ed25519` and the public key to `~/.ssh/id_ed25519.pub`.

`gen-key` never overwrites. If either file exists, it stops with `key files already exist`.

For a post-quantum key, pass `--type mldsa44-ed25519`:

```sh
easy-sshca gen-key --type mldsa44-ed25519
```

This writes `~/.ssh/id_mldsa44_ed25519` and `~/.ssh/id_mldsa44_ed25519.pub`. The key combines ML-DSA-44 and Ed25519 signatures. Both your OpenSSH client and the hosts need OpenSSH 10.6 or later to use it.

For the stronger composite, pass `--type mldsa87-p384`. It writes `~/.ssh/id_mldsa87_p384` and combines ML-DSA-87 with ECDSA P-384 signatures. No OpenSSH release supports it yet. It is in the OpenSSH development tree after 10.6, where it is off by default; see [Enabling mldsa87-p384 in OpenSSH](#enabling-mldsa87-p384-in-openssh).

`ssh-keygen` works too, and it can protect the private key with a passphrase:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
# Or, with OpenSSH 10.6 or later:
ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa44_ed25519
# Or, with an OpenSSH build that supports it:
ssh-keygen -t mldsa87-p384 -f ~/.ssh/id_mldsa87_p384
```

Note: a passphrase never reaches the CA. Signing reads the public key only.

### 3. Point the configuration at your public key

Add `public_key` under `defaults` in `~/.config/easy-sshca/config.yaml`:

```yaml
version: 1
server: https://ca.example.com:9443
api_key: esca_at_01a08de5-dfe3-70a9-8021-8d101078cbb5_...
defaults:
  zone: null
  public_key: ~/.ssh/id_ed25519.pub
  duration: 1h
```

Note: set `zone` to a zone name too, and you can run `easy-sshca sign` with no arguments.

### 4. Enroll a TOTP authenticator

Start the enrollment:

```sh
easy-sshca totp enroll
```

The command prints a QR code and the secret in text form. Scan the QR code with your authenticator app. Enter the six-digit code at the prompt to confirm.

After enrollment, every signing request asks for a code.

### 5. Sign your key

Request a certificate from the `production` zone:

```sh
easy-sshca sign production
```

Enter the TOTP code at the prompt. The command writes the certificate to `~/.ssh/id_ed25519-cert.pub`.

Now log in. OpenSSH sends the certificate with the key automatically:

```sh
ssh alice@host.example.com
```

The certificate expires after the duration in your configuration. Run `sign --force` to replace it.

## For server operators

### 1. Initialize the instance on your local machine

```sh
easy-sshca server init --name "My SSH CA" --folder ./my-ca
```

This creates three files in `./my-ca`:

- `ca.db`, the encrypted database
- `server.yaml`, the server configuration
- `admin.yaml`, your admin credential and the bootstrap secret

Keep `admin.yaml` on your local machine. Never copy it to the server.

### 2. Prepare the server configuration

Edit `./my-ca/server.yaml` for the real host. Set the database path and bind the listeners to all interfaces. Leave the `tls` block exactly as `server init` wrote it:

```yaml
version: 1
database: /var/lib/easy-sshca/ca.db
rpc_listen: 0.0.0.0:9443
https_listen: 0.0.0.0:9444
metrics_listen: 127.0.0.1:9445          # optional; loopback addresses only
tls:
  certificate_pem: |
    -----BEGIN CERTIFICATE-----
    ...                                # leave as generated
  private_key_pem: |
    -----BEGIN PRIVATE KEY-----
    ...                                # leave as generated
limits:
  request_bytes: 65536
  rpc_timeout: 10s
  database_queue: 128
```

### 3. Copy the database and configuration to the server

The database is encrypted with the bootstrap secret, which stays on your local machine:

```sh
ssh root@ca.example.com 'mkdir -p -m 700 /var/lib/easy-sshca /etc/easy-sshca'
scp ./my-ca/ca.db root@ca.example.com:/var/lib/easy-sshca/ca.db
scp ./my-ca/server.yaml root@ca.example.com:/etc/easy-sshca/server.yaml
```

Start the server on the host:

```sh
easy-sshca server start --config /etc/easy-sshca/server.yaml
```

The server starts locked. Every operation except `unlock` fails, and `/health/ready` reports `locked`.

### 4. Point the admin configuration at the server

Edit `./my-ca/admin.yaml` and change `server` to your CA address. Leave `tls_ca_pem` in place; it is how the client trusts the server certificate:

```yaml
version: 1
server: https://ca.example.com:9443
api_key: esca_ad_01a08de5-b018-7398-8cda-6c5d3fb62caf_...
bootstrap_secret: QVYcKDvuJZhYW3j8dt9vPxA6GRglTeXujc9iLowfu8o
tls_ca_pem: |
  -----BEGIN CERTIFICATE-----
  ...                                  # leave as generated
defaults:
  zone: null
  public_key: null
  duration: null
```

The init certificate is a self-signed leaf. The client pins its public key, so changing the server address does not require reissuing it.

With a CA-issued server certificate, put the issuing CA certificate bundle in `tls_ca_pem` or `tls_ca`.
The client verifies the certificate chain, validity, and server name.
Only a single self-signed leaf enables public-key pinning; CA certificates and bundles use hostname verification.

For port forwarding with a CA-issued certificate, set `tls_server_name` to the name on that certificate:

```yaml
server: https://localhost:9443
tls_server_name: ca.example.com
```

This override also applies when using native roots without `tls_ca` or `tls_ca_pem`.
Forward the port with:

```sh
ssh -L 9443:localhost:9443 ca.example.com
```

### 5. Unlock the server

```sh
easy-sshca --config ./my-ca/admin.yaml server unlock
```

The command sends the bootstrap secret from `admin.yaml`. The server derives the database key and holds it in memory only.

CAUTION: repeat this step after every server restart. A restarted server stays locked and signs nothing until you unlock it.

### 6. Create the first zone

A zone owns one CA key. Create one called `production`:

```sh
easy-sshca --config ./my-ca/admin.yaml admin zone add production --max-duration 1d
```

The CA key is `ed25519` by default. For a post-quantum CA key, add `--algorithm mldsa44-ed25519` or `--algorithm mldsa87-p384`. Every host in the zone needs OpenSSH 10.6 or later to trust an `mldsa44-ed25519` CA. An `mldsa87-p384` CA needs an OpenSSH build that supports it, with the algorithm enabled; see [Enabling mldsa87-p384 in OpenSSH](#enabling-mldsa87-p384-in-openssh). A zone with any CA algorithm can sign every supported kind of user key.

Print the zone's CA public key:

```sh
easy-sshca --config ./my-ca/admin.yaml pub-key production
```

Install that key on every SSH host and point `TrustedUserCAKeys` at it. See [TrustedUserCAKeys and AuthorizedPrincipalsFile](https://man.openbsd.org/sshd_config#TrustedUserCAKeys). Hosts can also fetch it from `https://ca.example.com:9444/zones/production/ca.pub`.

### 7. Create the first user and access token

Add the user, grant zone access, and export a client configuration:

```sh
easy-sshca --config ./my-ca/admin.yaml admin user add alice --max-duration 1d
easy-sshca --config ./my-ca/admin.yaml admin user zone grant alice production
easy-sshca --config ./my-ca/admin.yaml admin access-token add \
  --user alice --name laptop --max-duration 1h -o alice.yaml
```

`alice.yaml` holds the server address, the access token, and the TLS trust certificate. Use a `.json` filename to export JSON instead.

The username becomes the certificate principal. Each SSH host needs an account named `alice`.

### 8. Deliver the configuration

WARNING: never send `alice.yaml` in plain text. Anyone who reads the file can request certificates as that user.

Encrypt the file before you send it, or use a secret manager. For example, with `age`:

```sh
age -R alice_age.pub -o alice.yaml.age alice.yaml
```

Delete your copy after delivery. To revoke a leaked token, run `admin access-token remove --user alice --name laptop`.

## Importing an existing CA

To reuse an existing `ed25519`, `mldsa44-ed25519` or `mldsa87-p384` SSH CA, import its unencrypted OpenSSH private key instead of running `zone add`:

```sh
easy-sshca --config ./my-ca/admin.yaml admin zone import production --file ./existing_ca
# Or read the key from stdin:
easy-sshca --config ./my-ca/admin.yaml admin zone import production --stdin < ./existing_ca
```

Import creates a new zone and preserves the CA fingerprint. It never replaces an existing zone.

Each CA key can belong to only one zone, including inactive zones. This also covers pending migration keys and keys retired by a migration. Changing a key's comment does not create a new CA identity.

Remove a zone and revoke all of its user grants with `easy-sshca --config ./my-ca/admin.yaml admin zone remove production`. Removal preserves certificate history and prevents the CA key from being imported again.

Before importing, inventory every host that already trusts the CA. Treat those hosts as part of the zone's access scope. OpenSSH enforces CA trust and principals, not this application's zone names. Use a fresh CA key when hosts require separate access scopes.

## Migrating a zone to a post-quantum CA key

An existing zone can move from its `ed25519` CA key to a new `mldsa44-ed25519` or `mldsa87-p384` CA key without breaking logins. A certificate carries one CA signature, so every host must trust the new key before the CA signs with it. The migration has two steps.

Before you start, make sure every host in the zone can verify the new algorithm:

- `mldsa44-ed25519` needs OpenSSH 10.6 or later.
- `mldsa87-p384` needs an OpenSSH build that supports it, with the algorithm enabled. See [Enabling mldsa87-p384 in OpenSSH](#enabling-mldsa87-p384-in-openssh).

### 1. Start the migration

```sh
easy-sshca --config ./my-ca/admin.yaml admin zone migrate start production
```

This generates a pending `mldsa44-ed25519` CA key. The zone keeps signing with its current key. For an `mldsa87-p384` key, add `--algorithm mldsa87-p384`.

While the migration is pending, `pub-key production` prints both keys, with the new one marked `(pending migration)`. `https://ca.example.com:9444/zones/production/ca.pub` serves both keys, one per line. `admin zone list` shows the pending algorithm under `Migrating to`.

### 2. Make every host trust both keys

Put both keys in each host's `TrustedUserCAKeys` file. Hosts that fetch `ca.pub` get both keys on their next fetch. The `ETag` changes when the set of keys changes.

Existing certificates keep working, because the current key is still trusted.

### 3. Finish the migration

When every host trusts the new key, finish the migration:

```sh
easy-sshca --config ./my-ca/admin.yaml admin zone migrate finish production
```

The zone now signs with the new key, and the old key is retired. Certificates signed by the old key stay valid on hosts that still trust it, until they expire. After the longest certificate duration has passed, remove the old key from `TrustedUserCAKeys`. `ca.pub` serves only the new key.

To cancel before finishing, run `admin zone migrate abort production`. The zone keeps its current key and discards the pending one.

Retired and discarded keys can never be imported again. Removing a zone also discards its pending key. Users do not need to change anything: a post-quantum CA signs `ed25519` user keys too.

`migrate start` takes `--algorithm`, which defaults to `mldsa44-ed25519`. Pass `--algorithm ed25519` to rotate to a fresh `ed25519` key the same way. A zone can also migrate again later, for example from `mldsa44-ed25519` to `mldsa87-p384`.

## Enabling mldsa87-p384 in OpenSSH

`ssh-mldsa87-p384` combines ML-DSA-87 with ECDSA P-384. It is in the OpenSSH development tree after 10.6, which builds it only with OpenSSL. No OpenSSH release includes it yet, and OpenSSH does not enable it by default.

On each host with an `mldsa87-p384` zone CA, allow it as a CA signature algorithm in `sshd_config`:

```
CASignatureAlgorithms +ssh-mldsa87-p384
```

If users have `mldsa87-p384` keys, each host must also accept their certificates in `sshd_config`:

```
PubkeyAcceptedAlgorithms +ssh-mldsa87-p384-cert
```

Each user's client must also offer them, in `~/.ssh/config`:

```
PubkeyAcceptedAlgorithms +ssh-mldsa87-p384-cert
```

`ssh-keygen -Y verify` does not accept `mldsa87-p384` CAs yet. Its list of CA algorithms is fixed and cannot be changed in configuration.

### Metrics and audit retention

Metrics are disabled unless `metrics_listen` is configured. Scrape `http://127.0.0.1:9445/metrics` locally when using the example configuration.
The public HTTPS listener does not serve `/metrics`.

The encrypted database retains the newest 10,000 audit events in insertion order.
Older events are deleted after each audit write and when the database opens.
Malformed credentials produce `MALFORMED_CREDENTIAL` events with empty actor fields.
Export audit events before eviction if you need longer retention.

Rate limits group IPv6 sources by /64. IPv4-mapped addresses share limits with their IPv4 equivalents.
When the 10,000-bucket table fills, new buckets replace the oldest buckets.

## Docker integration tests

`tests/docker.rs` runs the CA, the CLI and real SSH hosts in Docker containers. The tests start the containers themselves with [testcontainers](https://crates.io/crates/testcontainers), so they need only Docker. They are ignored by default:

```sh
cargo test --test docker -- --ignored
```

The first run builds two images from `tests/docker`, which takes a few minutes because one of them compiles OpenSSH. Later runs reuse them until those files change. Every container gets the `easy-sshca` binary that Cargo built for the test run, so code changes need no image rebuild.

Each test starts its own containers on its own Docker network, and removes them afterwards. Set `TESTCONTAINERS_COMMAND=keep` to leave them running for debugging. When a test fails, it prints the end of the server and host logs. A test can start these containers:

- `ca` runs the server.
- `client` runs the admin and user CLI and the SSH client.
- `host-pq` runs an OpenSSH development build with `mldsa87-p384` enabled.
- `host-pq-default` runs the same build with OpenSSH's default algorithms, which leave out `mldsa87-p384`.
- `host-stock` runs Debian's OpenSSH 10.0, which has no post-quantum key types.

Hosts fetch their `TrustedUserCAKeys` from `ca.pub`, as a cron job would.

The tests cover:

- `signing_and_login`: each user key type on each host, principals, host CA trust, zone grants and certificate expiry.
- `ca_algorithms_and_import`: which hosts accept each CA algorithm, hosts that trust several zones, and importing an `ssh-keygen` CA.
- `duration_limits`: certificate lifetimes capped by the zone, user and access token limits.
- `revocation_and_restart`: removed access tokens, deactivated users and zones, revoked grants, removed zones, and unlocking after a restart.
- `totp_protected_signing`: TOTP enrollment, and wrong, missing and replayed codes.
- `ca_migration`: `ed25519` to `mldsa44-ed25519` while hosts trust both keys, an aborted migration, then `mldsa44-ed25519` to `mldsa87-p384`. Hosts refuse retired keys after refreshing, and hosts that cannot verify the new CA refuse its certificates.
