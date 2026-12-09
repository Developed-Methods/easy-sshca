# syntax=docker/dockerfile:1
# An OpenSSH development build that supports ssh-ed25519, ssh-mldsa44-ed25519
# and ssh-mldsa87-p384, for the integration tests in tests/docker.rs. The
# tests build this image and copy the easy-sshca binary into each container.
# The image runs the CA server, the client and the post-quantum SSH hosts.
#
# The build context holds the files the tests pass in, not the repository.

ARG DEBIAN_RELEASE=trixie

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

FROM debian:${DEBIAN_RELEASE}-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/empty --shell /usr/sbin/nologin sshd \
    && mkdir -p -m 0755 /var/empty /etc/ssh
COPY --from=openssh /opt/openssh /opt/openssh
ENV PATH=/opt/openssh/bin:/opt/openssh/sbin:$PATH
COPY ssh_config /etc/ssh/ssh_config
COPY --chmod=0755 ca-entrypoint.sh host-entrypoint.sh refresh-ca.sh /usr/local/bin/
RUN useradd -m -s /bin/bash -p '*' alice && useradd -m -s /bin/bash -p '*' bob
