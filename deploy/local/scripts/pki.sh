#!/bin/sh
# DEV ONLY. Creates the local CA and every certificate the e2e stack uses, under $1 (default
# deploy/local/out/pki). Nothing here is a real certificate; the CA is trusted only inside the
# e2e containers. Re-running keeps an existing CA and only creates missing leaves.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../out/pki}
mkdir -p "$out"
cd "$out"

if [ ! -f ca.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=HsuLab e2e local CA (dev only)" -keyout ca.key -out ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi

# leaf NAME DNS_SANS... : a server+client certificate signed by the local CA.
leaf() {
  name=$1; shift
  # An existing leaf is kept only when it already names every host in the list (a new name, such as
  # relay.hsulab.net for the owner's direct tunnels, makes the old one stale).
  if [ -f "$name.pem" ]; then
    stale=0
    for d in "$@"; do
      openssl x509 -in "$name.pem" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$d" || stale=1
    done
    [ "$stale" = 0 ] && return 0
  fi
  sans=""
  for d in "$@"; do sans="${sans}DNS:$d,"; done
  sans=${sans%,}
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1" -keyout "$name.key" -out "$name.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\n' "$sans" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
    -extfile "$name.ext" -out "$name.pem" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
}

leaf portal portal.hsulab.net
leaf relay-public relay.hsulab.test relay.hsulab.net
leaf connect-internal connect-api
leaf relay-internal connect-relay
leaf relay-client connect-relay
leaf connect-client connect-api
chmod 600 ./*.key
echo "pki ready in $out"
