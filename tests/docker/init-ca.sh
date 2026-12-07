#!/bin/sh
# Initialize the CA instance on the state volume, and publish its TLS
# certificate so hosts can fetch ca.pub over verified HTTPS.
set -eu

if [ ! -f /state/ca/admin.yaml ]; then
    easy-sshca server init \
        --name "Docker integration" \
        --folder /state/ca \
        --server ca \
        --rpc-listen 0.0.0.0:9443 \
        --https-listen 0.0.0.0:9444
    # The generated database path is relative to the working directory.
    sed -i 's|^database: ca.db$|database: /state/ca/ca.db|' /state/ca/server.yaml
    grep -q '^database: /state/ca/ca.db$' /state/ca/server.yaml
fi

# admin.yaml holds the certificate as an indented tls_ca_pem block.
awk '
    /^tls_ca_pem:/ { inside = 1; next }
    inside && /^  / { sub(/^  /, ""); print; next }
    inside { exit }
' /state/ca/admin.yaml > /ca-public/tls.pem
grep -q "BEGIN CERTIFICATE" /ca-public/tls.pem
