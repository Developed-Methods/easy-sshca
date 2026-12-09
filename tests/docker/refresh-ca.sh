#!/bin/sh
# Usage: refresh-ca.sh [ZONE...]
#
# Replace this host's TrustedUserCAKeys with the CA keys the server at
# $CA_HOST publishes for each zone, the way a host would from cron. With no
# zones, the host trusts no CA. The server's certificate only names
# localhost, so connect to $CA_HOST while verifying that name against the
# certificate in /ca-public/tls.pem.
set -eu

keys=/etc/ssh/trusted_user_ca_keys
tmp=$(mktemp "$keys.XXXXXX")
trap 'rm -f "$tmp"' EXIT
for zone in "$@"; do
    published=$(curl -fsS \
        --cacert /ca-public/tls.pem \
        --connect-to "localhost:9444:$CA_HOST:9444" \
        "https://localhost:9444/zones/$zone/ca.pub")
    printf '%s\n' "$published" >> "$tmp"
done
chmod 0644 "$tmp"
mv "$tmp" "$keys"
trap - EXIT
