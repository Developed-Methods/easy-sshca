# syntax=docker/dockerfile:1
# Images for the Docker integration tests. See tests/docker/run.sh.
#
# Targets:
#   pq     easy-sshca and an OpenSSH development build that supports
#          ssh-ed25519, ssh-mldsa44-ed25519 and ssh-mldsa87-p384. Used for the
#          CA server, the client and one SSH host.
#   stock  Debian's packaged OpenSSH (10.0, no composite algorithms), used as
#          an SSH host that predates the post-quantum key types.

ARG RUST_VERSION=1.98.0
ARG DEBIAN_RELEASE=trixie

FROM rust:${RUST_VERSION}-${DEBIAN_RELEASE} AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --bin easy-sshca \
    && cp target/debug/easy-sshca /usr/local/bin/easy-sshca

FROM debian:${DEBIAN_RELEASE} AS openssh
# OpenSSH portable from after 10.6, the first tree with ssh-mldsa87-p384.
# That key type is only built with OpenSSL.
ARG OPENSSH_COMMIT=0b7ebf7749a68badb2ef4f85ee7d645780d9ef2d
ARG OPENSSH_SHA256=b8067b2435defecf6574c2e8042fd0add068d00edc231719cacf1dba58bfc49e
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        autoconf automake build-essential ca-certificates curl libssl-dev zlib1g-dev
WORKDIR /build
RUN curl -fsSL -o openssh.tar.gz \
        "https://github.com/openssh/openssh-portable/archive/${OPENSSH_COMMIT}.tar.gz" \
    && echo "${OPENSSH_SHA256}  openssh.tar.gz" | sha256sum -c - \
    && tar xzf openssh.tar.gz --strip-components=1 \
    && autoreconf -i \
    && ./configure --prefix=/opt/openssh --sysconfdir=/etc/ssh \
        --with-privsep-path=/var/empty --with-privsep-user=sshd --without-pam \
    && make -j"$(nproc)" \
    && make install-nokeys

FROM debian:${DEBIAN_RELEASE}-slim AS pq
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/empty --shell /usr/sbin/nologin sshd \
    && mkdir -p -m 0755 /var/empty /etc/ssh
COPY --from=openssh /opt/openssh /opt/openssh
ENV PATH=/opt/openssh/bin:/opt/openssh/sbin:$PATH
COPY --from=build /usr/local/bin/easy-sshca /usr/local/bin/easy-sshca
COPY tests/docker/ssh_config /etc/ssh/ssh_config
COPY --chmod=0755 tests/docker/init-ca.sh tests/docker/host-entrypoint.sh tests/docker/refresh-ca.sh /usr/local/bin/
RUN useradd -m -s /bin/bash -p '*' alice && useradd -m -s /bin/bash -p '*' bob

FROM debian:${DEBIAN_RELEASE}-slim AS stock
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd
COPY --chmod=0755 tests/docker/host-entrypoint.sh tests/docker/refresh-ca.sh /usr/local/bin/
RUN useradd -m -s /bin/bash -p '*' alice && useradd -m -s /bin/bash -p '*' bob
