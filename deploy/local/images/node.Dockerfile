# DEV ONLY. Users: alice (the laptop owner), labop (passwordless sudo: a person who runs sudo with no prompt) and
# pwuser (sudo asks for a password: used for the Ctrl-C at the sudo prompt). One Debian image for the two machine containers and the laptop container. The build
# context is deploy/local/out/ctx, which the e2e script fills with the hsulab binary, the local CA
# and the files in deploy/local/images. The systemctl shim stands in for systemd (no init here).
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates openssh-server openssh-client sudo \
      python3 iproute2 iptables curl jq procps \
 && rm -rf /var/lib/apt/lists/*
COPY hsulab-ca.pem /usr/local/share/ca-certificates/hsulab-e2e-ca.crt
RUN update-ca-certificates
COPY hsulab /usr/local/bin/hsulab
COPY systemctl /usr/local/bin/systemctl
COPY e2e-entrypoint.sh /usr/local/bin/e2e-entrypoint
RUN chmod 0755 /usr/local/bin/hsulab /usr/local/bin/systemctl /usr/local/bin/e2e-entrypoint \
 && useradd -m -s /bin/bash alice \
 && useradd -m -s /bin/bash labop \
 && echo 'labop ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/labop && chmod 0440 /etc/sudoers.d/labop \
 && useradd -m -s /bin/bash pwuser \
 && echo 'pwuser:e2e-only-pass' | chpasswd \
 && echo 'pwuser ALL=(ALL) ALL' > /etc/sudoers.d/pwuser && chmod 0440 /etc/sudoers.d/pwuser \
 && mkdir -p /srv/www
ENTRYPOINT ["/usr/local/bin/e2e-entrypoint"]
