#!/bin/sh
# Initialize the CA instance on first start, then run the server. The server
# stays locked until it is unlocked with the admin configuration in
# /state/ca/admin.yaml. CA_HOST is the name clients and hosts reach it by.
set -eu

if [ ! -f /state/ca/server.yaml ]; then
    easy-sshca server init \
        --name "Docker integration" \
        --folder /state/ca \
        --server "$CA_HOST" \
        --rpc-listen 0.0.0.0:9443 \
        --https-listen 0.0.0.0:9444
    # The generated database path is relative to the working directory.
    sed -i 's|^database: ca.db$|database: /state/ca/ca.db|' /state/ca/server.yaml
    grep -q '^database: /state/ca/ca.db$' /state/ca/server.yaml
fi

exec easy-sshca server start --config /state/ca/server.yaml
