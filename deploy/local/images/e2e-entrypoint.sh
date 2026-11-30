#!/bin/sh
# DEV ONLY. Container start for the local e2e stack. ROLE is machine or laptop.
# It does not install or start hsulabd: enrollment does that, exactly as on a real machine.
set -eu
ROLE=${ROLE:-machine}
# Docker bind-mounts /etc/hosts. The daemon replaces the file by rename, which a bind mount refuses
# (EBUSY), and a real machine has a plain file. Unmount it here (needs SYS_ADMIN in compose).
if grep -q ' /etc/hosts ' /proc/mounts 2>/dev/null; then
  cp /etc/hosts /tmp/hosts.docker 2>/dev/null || true
  umount /etc/hosts 2>/dev/null || echo "e2e-entrypoint: could not unmount /etc/hosts" >&2
fi
mkdir -p /root/.ssh /var/lib/hsulabd
chmod 700 /root/.ssh
if [ -f /e2e/ssh/id_ed25519.pub ]; then
  install -m 600 /e2e/ssh/id_ed25519.pub /root/.ssh/authorized_keys
fi
# The daemon's relay target points at the local relay (relay.hsulab.test), not the production relay.
# autoUpdate is off: the e2e stack must not reach GitHub.
cat > /var/lib/hsulabd/settings.json <<JSON
{"autoUpdate": false,
 "relay": {"host": "relay.hsulab.test", "quicAddr": "relay.hsulab.test:443",
           "tcpAddr": "relay.hsulab.test:443", "wsUrl": "wss://relay.hsulab.test/v1/ws"}}
JSON
if [ "$ROLE" = laptop ]; then
  install -d -o alice -g alice -m 700 /home/alice/.ssh
  install -o alice -g alice -m 600 /e2e/ssh/id_ed25519 /home/alice/.ssh/id_ed25519
  printf 'Host *\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile /home/alice/.ssh/known_hosts\n' > /home/alice/.ssh/config
  chown alice:alice /home/alice/.ssh/config
else
  ssh-keygen -A >/dev/null 2>&1
  mkdir -p /run/sshd
  /usr/sbin/sshd -o PidFile=/run/sshd.pid
  # The web service of this machine. Other services are added by the e2e script.
  printf '<!doctype html><title>e2e</title><p>hello from %s</p>\n' "$(hostname)" > /srv/www/index.html
  (cd /srv/www && exec python3 -m http.server 8888 --bind 0.0.0.0) >/var/log/web-8888.log 2>&1 &
fi
echo "e2e-entrypoint: $ROLE ready"
exec sleep infinity
