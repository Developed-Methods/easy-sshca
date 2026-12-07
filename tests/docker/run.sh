#!/usr/bin/env bash
# Docker integration tests: a CA server, a client and two SSH hosts.
#
#   host-pq     OpenSSH development build with ed25519, mldsa44-ed25519 and
#               mldsa87-p384 (enabled in sshd_config).
#   host-stock  Debian's OpenSSH 10.0, with no composite algorithms.
#
# Hosts fetch their TrustedUserCAKeys from the CA's ca.pub endpoint
# (refresh-ca.sh), and the client logs in with certificates from the CLI.
#
# Usage: tests/docker/run.sh [--keep]
#   --keep  leave the containers running after the tests, for debugging.
#           Remove them with: docker compose -f tests/docker/compose.yaml down -v
set -euo pipefail

cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-easy-sshca-it}
keep=false
[[ ${1:-} == --keep ]] && keep=true

dc() { docker compose -f compose.yaml "$@"; }

finish() {
    local status=$?
    if [[ $status -ne 0 ]]; then
        echo "--- service logs ---" >&2
        dc logs --no-color --tail 40 ca host-pq host-stock >&2 || true
        echo "FAILED" >&2
    fi
    if ! $keep; then
        dc down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap finish EXIT

step() { printf '\n==> %s\n' "$*"; }
pass() { printf '    ok: %s\n' "$*"; }
fail() {
    printf '    FAIL: %s\n' "$*" >&2
    exit 1
}

# Commands in the client container.
client() { dc exec -T client "$@"; }
admin() { client easy-sshca --config /state/ca/admin.yaml "$@"; }
alice() { client easy-sshca --config /root/alice.yaml "$@"; }

# refresh HOST ZONE...: the host replaces its trusted CA keys with the zones'.
refresh() {
    local host=$1
    shift
    dc exec -T "$host" refresh-ca.sh "$@"
}

trusted_count() {
    dc exec -T "$1" grep -c . /etc/ssh/trusted_user_ca_keys || true
}

# new_token NAME: give alice a fresh access token in /root/alice.yaml. The
# server allows 10 certificates per minute per token, so each group of
# scenarios uses its own token.
new_token() {
    client rm -f /root/alice.yaml
    admin admin access-token add --user alice --name "$1" --max-duration 1d \
        -o /root/alice.yaml >/dev/null
}

# gen_key NAME ALGORITHM: a user key at /root/keys/NAME.
gen_key() {
    client mkdir -p -m 700 /root/keys
    alice gen-key --type "$2" --file "/root/keys/$1" >/dev/null
}

# sign KEY ZONE [DURATION]: certify /root/keys/KEY.pub.
sign() {
    alice sign "$2" --file "/root/keys/$1.pub" --duration "${3:-1h}" --force >/dev/null
}

# snapshot KEY NAME: freeze the key and its current certificate as NAME, so a
# login with NAME always presents that certificate.
snapshot() {
    client sh -c "mkdir -p -m 700 /root/certs/$2 \
        && cp /root/keys/$1 /root/certs/$2/id \
        && cp /root/keys/$1.pub /root/certs/$2/id.pub \
        && cp /root/keys/$1-cert.pub /root/certs/$2/id-cert.pub"
}

# signing_ca NAME: the signature algorithm of the CA that signed NAME.
signing_ca() {
    client ssh-keygen -L -f "/root/certs/$1/id-cert.pub" |
        sed -n 's/.*Signing CA: .*(using \(.*\))$/\1/p'
}

login() {
    local host=$1 user=$2 cert=$3
    client ssh -i "/root/certs/$cert/id" "$user@$host" whoami 2>&1
}

expect_login() {
    local host=$1 user=$2 cert=$3 output
    if output=$(login "$host" "$user" "$cert") && [[ $output == "$user" ]]; then
        pass "$cert logs in to $host as $user"
    else
        fail "$cert could not log in to $host as $user: $output"
    fi
}

expect_denied() {
    local host=$1 user=$2 cert=$3 output
    if output=$(login "$host" "$user" "$cert"); then
        fail "$cert unexpectedly logged in to $host as $user"
    fi
    # Refused by sshd, not failed for another reason such as a dead host.
    [[ $output == *"Permission denied (publickey)"* ]] ||
        fail "$cert login to $host as $user failed unexpectedly: $output"
    pass "$cert is refused by $host as $user"
}

expect_failure() {
    local what=$1 pattern=$2 output
    shift 2
    if output=$("$@" 2>&1); then
        fail "$what unexpectedly succeeded"
    fi
    [[ $output == *"$pattern"* ]] || fail "$what failed without '$pattern': $output"
    pass "$what fails: $pattern"
}

expect_equal() {
    [[ $2 == "$3" ]] || fail "$1: expected '$3', got '$2'"
    pass "$1: $3"
}

step "Build images and start the CA, client and hosts"
dc down -v --remove-orphans >/dev/null 2>&1 || true
dc build --quiet
dc up -d --wait

step "Unlock the CA and create a user"
admin server unlock >/dev/null
admin admin user add alice --max-duration 1d >/dev/null
new_token basic
pass "alice has an access token"

# ----------------------------------------------------------------------------
step "Basic: sign an ed25519 key and log in"
admin admin zone add basic --max-duration 1d >/dev/null
admin admin user zone grant alice basic >/dev/null
refresh host-pq basic
refresh host-stock basic
gen_key ed25519 ed25519
sign ed25519 basic
snapshot ed25519 basic-ed25519
expect_equal "basic CA" "$(signing_ca basic-ed25519)" ssh-ed25519
expect_login host-pq alice basic-ed25519
expect_login host-stock alice basic-ed25519

step "Basic: the certificate principal is enforced"
expect_denied host-pq bob basic-ed25519
expect_denied host-stock bob basic-ed25519

step "Basic: hosts only accept CAs they trust"
refresh host-stock
expect_denied host-stock alice basic-ed25519
refresh host-stock basic
expect_login host-stock alice basic-ed25519

step "Basic: zone grants are enforced"
admin admin zone add restricted --max-duration 1d >/dev/null
expect_failure "signing for an ungranted zone" "access denied" sign ed25519 restricted

step "Basic: certificates expire"
sign ed25519 basic 5s
snapshot ed25519 basic-short
expect_login host-pq alice basic-short
sleep 7
expect_denied host-pq alice basic-short

step "Basic: a removed access token can no longer sign"
admin admin access-token remove --user alice --name basic >/dev/null
expect_failure "signing with a removed token" "invalid credential" sign ed25519 basic
new_token basic-2
sign ed25519 basic
pass "a new token signs again"

step "Basic: import an existing CA made by ssh-keygen"
client ssh-keygen -q -t ed25519 -N '' -C imported-ca -f /root/imported_ca
admin admin zone import imported --file /root/imported_ca >/dev/null
admin admin user zone grant alice imported >/dev/null
expect_equal "published imported CA" \
    "$(client curl -fsSk https://ca:9444/zones/imported/ca.pub | cut -d' ' -f1-2)" \
    "$(client cut -d' ' -f1-2 /root/imported_ca.pub)"
refresh host-stock imported
sign ed25519 imported
snapshot ed25519 imported-ed25519
expect_login host-stock alice imported-ed25519
expect_failure "importing the same CA again" "already belongs to a zone" \
    admin admin zone import imported-again --file /root/imported_ca

step "Basic: a restarted CA stays locked until unlocked"
dc restart ca >/dev/null 2>&1
dc up -d --wait ca >/dev/null 2>&1
expect_failure "signing while locked" "locked" sign ed25519 basic
admin server unlock >/dev/null
sign ed25519 basic
snapshot ed25519 basic-after-restart
expect_login host-pq alice basic-after-restart

# ----------------------------------------------------------------------------
step "Migration: ed25519 zone with logins on both hosts"
new_token migration
admin admin zone add prod --max-duration 1d >/dev/null
admin admin user zone grant alice prod >/dev/null
gen_key mldsa44 mldsa44-ed25519
gen_key mldsa87 mldsa87-p384
refresh host-pq prod
refresh host-stock prod
sign ed25519 prod
snapshot ed25519 prod-v1
expect_equal "prod CA" "$(signing_ca prod-v1)" ssh-ed25519
expect_login host-pq alice prod-v1
expect_login host-stock alice prod-v1

step "Migration: start ed25519 -> mldsa44-ed25519"
admin admin zone migrate start prod >/dev/null
zones=$(admin admin zone list)
[[ $zones == *"Migrating to"* && $zones == *mldsa44-ed25519* ]] ||
    fail "zone list does not show the migration: $zones"
pass "zone list shows the pending mldsa44-ed25519 key"
refresh host-pq prod
refresh host-stock prod
expect_equal "host-pq trusted keys during migration" "$(trusted_count host-pq)" 2
expect_login host-pq alice prod-v1
expect_login host-stock alice prod-v1
sign ed25519 prod
snapshot ed25519 prod-during
expect_equal "CA while migrating" "$(signing_ca prod-during)" ssh-ed25519
expect_login host-stock alice prod-during

step "Migration: finish; new certificates use mldsa44-ed25519"
admin admin zone migrate finish prod >/dev/null
sign ed25519 prod
snapshot ed25519 prod-v2
sign mldsa44 prod
snapshot mldsa44 prod-v2-mldsa44
expect_equal "CA after finishing" "$(signing_ca prod-v2)" ssh-mldsa44-ed25519
# host-pq still trusts both keys until it refreshes.
expect_login host-pq alice prod-v1
expect_login host-pq alice prod-v2
expect_login host-pq alice prod-v2-mldsa44
# OpenSSH 10.0 cannot verify mldsa44-ed25519 CA signatures.
expect_denied host-stock alice prod-v2

step "Migration: hosts drop the retired ed25519 key"
refresh host-pq prod
expect_equal "host-pq trusted keys after migration" "$(trusted_count host-pq)" 1
expect_denied host-pq alice prod-v1
expect_login host-pq alice prod-v2

step "Migration: abort mldsa44-ed25519 -> mldsa87-p384"
before=$(dc exec -T host-pq cat /etc/ssh/trusted_user_ca_keys)
admin admin zone migrate start prod --algorithm mldsa87-p384 >/dev/null
refresh host-pq prod
expect_equal "host-pq trusted keys during migration" "$(trusted_count host-pq)" 2
admin admin zone migrate abort prod >/dev/null
refresh host-pq prod
[[ $(dc exec -T host-pq cat /etc/ssh/trusted_user_ca_keys) == "$before" ]] ||
    fail "trusted keys changed after abort"
pass "trusted keys after abort are unchanged"
sign ed25519 prod
snapshot ed25519 prod-after-abort
expect_equal "CA after abort" "$(signing_ca prod-after-abort)" ssh-mldsa44-ed25519
expect_login host-pq alice prod-after-abort

step "Migration: mldsa44-ed25519 -> mldsa87-p384"
admin admin zone migrate start prod --algorithm mldsa87-p384 >/dev/null
refresh host-pq prod
admin admin zone migrate finish prod >/dev/null
sign mldsa87 prod
snapshot mldsa87 prod-v3-mldsa87
sign ed25519 prod
snapshot ed25519 prod-v3
expect_equal "CA after second migration" "$(signing_ca prod-v3)" ssh-mldsa87-p384
expect_login host-pq alice prod-v3
expect_login host-pq alice prod-v3-mldsa87
expect_login host-pq alice prod-v2
refresh host-pq prod
expect_denied host-pq alice prod-v2
expect_login host-pq alice prod-v3

printf '\nAll Docker integration tests passed.\n'
