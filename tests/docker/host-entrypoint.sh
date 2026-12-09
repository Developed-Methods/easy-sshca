#!/bin/sh
# Run sshd as an SSH host that trusts the CA keys in
# /etc/ssh/trusted_user_ca_keys. refresh-ca.sh fills that file.
set -eu

sshd=$(command -v sshd)
[ -f /etc/ssh/host_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/host_ed25519
touch /etc/ssh/trusted_user_ca_keys

cat > /etc/ssh/sshd_config.test <<EOF
Port 22
HostKey /etc/ssh/host_ed25519
PidFile /run/sshd-test.pid
TrustedUserCAKeys /etc/ssh/trusted_user_ca_keys
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
LogLevel VERBOSE
EOF

if [ "${ENABLE_MLDSA87_P384:-}" = 1 ]; then
    # OpenSSH does not enable ssh-mldsa87-p384 by default.
    cat >> /etc/ssh/sshd_config.test <<EOF
CASignatureAlgorithms +ssh-mldsa87-p384
PubkeyAcceptedAlgorithms +ssh-mldsa87-p384-cert
EOF
fi

"$sshd" -t -f /etc/ssh/sshd_config.test
exec "$sshd" -D -e -f /etc/ssh/sshd_config.test
