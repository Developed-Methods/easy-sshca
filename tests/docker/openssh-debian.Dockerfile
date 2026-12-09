# syntax=docker/dockerfile:1
# Debian's packaged OpenSSH (10.0, with no composite algorithms), for the
# integration tests in tests/docker.rs. It runs an SSH host that predates the
# post-quantum key types.
#
# The build context holds the files the tests pass in, not the repository.

ARG DEBIAN_RELEASE=trixie

FROM debian:${DEBIAN_RELEASE}-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd
COPY --chmod=0755 host-entrypoint.sh refresh-ca.sh /usr/local/bin/
RUN useradd -m -s /bin/bash -p '*' alice && useradd -m -s /bin/bash -p '*' bob
