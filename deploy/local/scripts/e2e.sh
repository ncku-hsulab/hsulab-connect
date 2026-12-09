#!/usr/bin/env bash
# DEV ONLY. End-to-end test of HsuLab Connect with the real binaries in Docker containers.
#
#   mise run e2e-local            bring up, run every check, tear down (logs stay in out/)
#   E2E_KEEP=1 mise run e2e-local leave the stack running afterwards
#   E2E_SKIP_BUILD=1 ...          reuse the images and binaries from the last run
#
# Nothing here touches production, DNS or a remote service. Keys, tokens and certificates are
# fixed-for-this-run dev material under deploy/local/out/ (gitignored).
set -uo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)            # deploy/local
repo=$(cd "$here/../.." && pwd)                    # hsulab-connect
# The CLI under test: a checkout of the CLI (default: the release worktree). Override with HSULAB_CLI_DIR.
cli_src=${HSULAB_CLI_DIR:-/Users/henry753951/Developer/projects/lab-website/worktrees/hsulab-cli-release}
out="$here/out"
logs="$out/logs"
results="$out/results.txt"
cd "$here" || exit 1

export DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}
# Image tags are per project: Docker tags are global, so runs must not share them (compose.yaml uses the same prefix).
export E2E_PROJECT=${E2E_PROJECT:-hsulab-e2e-$(date +%s)}
E2E_IMG=$E2E_PROJECT
C() { docker compose -f "$here/compose.yaml" "$@"; }          # compose wrapper
X() { C exec -T "$@"; }                                        # exec without a TTY

pass=0; fail=0; blocked=0
: > "$results"
record() { # record STATUS NAME DETAIL
  printf '%-8s %s  %s\n' "$1" "$2" "${3:-}" | tee -a "$results"
}
# The sign-in user code comes from the printed Portal URL (user_code=XXXX-XXXX). Codes use letters and digits
# (A-Z2-9), so a digits-only pattern matched nothing for guided sign-ins and left them to expire.
user_code_in() { # user_code_in LOG: prints the sign-in user code from the printed device URL
  grep -oE 'user_code=[A-Z0-9]{4}-[A-Z0-9]{4}' "$1" | head -n 1 | sed 's/user_code=//'
}
# The pending-link code is the one in the signing URL. The first "代碼:" line is the Portal sign-in user code,
# which is a different code (Connect answers the link lookup with not_found for it).
link_code_in() { # link_code_in LOG: prints the device-link code (XXXX-XXXX) from the printed signing URL
  grep -oE 'signing/link/[A-Z0-9]{4}-[A-Z0-9]{4}' "$1" | head -n 1 | sed 's#signing/link/##'
}
check() { # check NAME COMMAND...   (command output goes to logs/<name>.log)
  local name=$1; shift
  local slug; slug=$(echo "$name" | tr -c 'A-Za-z0-9' '-' | tr 'A-Z' 'a-z')
  if "$@" >"$logs/$slug.log" 2>&1; then
    pass=$((pass+1)); record PASS "$name"
  else
    fail=$((fail+1)); record FAIL "$name" "see logs/$slug.log: $(tail -n 3 "$logs/$slug.log" | tr '\n' ' ' | cut -c1-300)"
    return 1
  fi
}
gate() { # gate NAME COMMAND...: a check the rest of the run depends on; on failure stop now instead of timing out
  check "$@" && return 0
  echo "E2E ABORT: '$1' failed; later checks depend on it (see logs/)." >&2
  teardown; exit 1
}
block() { # block NAME REASON
  blocked=$((blocked+1)); record BLOCKED "$1" "$2"
}

teardown() {
  C logs --no-color > "$logs/compose-all.log" 2>&1 || true
  if [ "${E2E_KEEP:-0}" != 1 ]; then C down -v --remove-orphans >"$logs/compose-down.log" 2>&1 || true; fi
  echo
  echo "pass=$pass fail=$fail blocked=$blocked   results: $results   logs: $logs"
}
trap teardown EXIT

mkdir -p "$out/pki" "$out/ssh" "$out/ctx" "$logs"
rm -f "$logs"/*.log

# --- 1. Material -----------------------------------------------------------------------------
if [ ! -f "$out/ssh/id_ed25519" ]; then ssh-keygen -q -t ed25519 -N '' -f "$out/ssh/id_ed25519"; fi
if [ ! -f "$out/secrets.env" ]; then
  printf 'CONNECT_ACTION_TOKEN_KEY=%s\nCONNECT_SSH_CA_SEAL_KEY=%s\n' \
    "$(openssl rand -base64 48 | tr -d '\n')" "$(openssl rand -base64 32 | tr -d '\n')" > "$out/secrets.env"
fi
sh "$here/scripts/pki.sh" "$out/pki" >"$logs/pki.log" 2>&1 || { record FAIL pki-setup; exit 1; }

# --- 2. Binaries and images --------------------------------------------------------------------
if [ "${E2E_SKIP_BUILD:-0}" != 1 ]; then
  check "build hsulab linux/arm64 (CLI worktree)" \
    bash -c "cd '$cli_src' && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o '$out/ctx/hsulab' ./cmd/hsulab" || exit 1
  cp "$out/pki/ca.pem" "$out/ctx/hsulab-ca.pem"
  cp "$here/images/systemctl" "$here/images/e2e-entrypoint.sh" "$out/ctx/"
  # Helper tests in the CLI's machinecmd package (gated by env): method A approval and policy upload.
  check "build e2e helper tests (linux/arm64 test binary)" \
    bash -c "cd '$cli_src' && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o '$out/ctx/e2e.test' ./internal/cmd/machinecmd" || exit 1
  check "build node image (machines, laptop)" docker build -q -t "$E2E_IMG-node:local" \
    -f "$here/images/node.Dockerfile" "$out/ctx" || exit 1
  check "build hsulab-connect image" docker build -q -t "$E2E_IMG-connect:local" -f "$repo/Dockerfile" "$repo" || exit 1
fi

# --- 3. Stack up ----------------------------------------------------------------------------
check "compose up (postgres, devportal, connect-api, connect-relay, machines, laptop)" \
  C up -d --build postgres devportal connect-api connect-relay machine-a machine-b machine-c laptop laptop-c \
    guided-op guided-collide guided-pw || exit 1
# Regression guard: exactly one container may answer to the name machine-a on the e2e network. A second
# holder (guided-collide was once named machine-a) makes `ssh root@machine-a` round-robin between machines.
check "machine-a is one host on the e2e network" bash -c \
  "[ \"\$(docker compose -f '$here/compose.yaml' exec -T laptop getent ahosts machine-a | awk '{print \$1}' | sort -u | wc -l | tr -d ' ')\" = 1 ]"

# Production guard: every client container must resolve the production names to a container on its own network.
# A container on a network without the aliases resolves real DNS and talks to production (seen once with
# guided-collide). Stop before any sign-in if any name escapes.
for ct in machine-a machine-b machine-c laptop laptop-c guided-op guided-collide guided-pw; do
  for name in portal.hsulab.net relay.hsulab.net; do
    gate "$ct resolves $name inside Docker, never production" bash -c \
      "ip=\$(docker compose -f '$here/compose.yaml' exec -T $ct getent hosts $name | awk '{print \$1}' | head -n1); case \"\$ip\" in 172.*|192.168.*|10.*) exit 0;; *) echo \"$ct: $name -> \${ip:-unresolved}\"; exit 1;; esac"
  done
done
gate "test containers have no route to the Internet (production fails closed)" bash -c \
  "! docker compose -f '$here/compose.yaml' exec -T laptop curl -s --max-time 4 -o /dev/null https://140.116.167.101 && ! docker compose -f '$here/compose.yaml' exec -T laptop curl -s --max-time 4 -o /dev/null https://1.1.1.1"

wait_for() { # wait_for NAME SECONDS COMMAND...
  local name=$1 secs=$2; shift 2
  for _ in $(seq 1 "$secs"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
check "postgres healthy" wait_for postgres 60 C exec -T postgres pg_isready -U postgres -d connect
check "devportal serves TLS as portal.hsulab.net" wait_for devportal 30 \
  X laptop curl -fsS https://portal.hsulab.net/healthz
check "connect-api migrations applied" wait_for connect-api 60 \
  bash -c "docker compose -f '$here/compose.yaml' logs connect-api 2>&1 | grep -q 'api listening'"
check "relay listening (internal API)" wait_for connect-relay 60 \
  bash -c "docker compose -f '$here/compose.yaml' logs connect-relay 2>&1 | grep -qi 'listen'"

# --- 4. Portal side: directory sync (P1/P2) ---------------------------------------------------
check "directory synced from Portal P1 (owner-a and owner-b ACTIVE)" wait_for connect-api 60 \
  bash -c "[ \"\$(docker compose -f '$here/compose.yaml' exec -T postgres psql -U postgres -d connect -tAc \"select count(*) from directory_users where status='ACTIVE'\" | tr -d ' ')\" -ge 2 ]"

# --- 5. CLI sign-in (device code against devportal) and Connect token (P6) ----------------------
cli_env='HSULAB_PORTAL=https://portal.hsulab.net HSULAB_CONNECT=http://connect-api:8080/api/v1 HSULAB_CREDENTIAL_STORE=file HSULAB_CONFIG_DIR=/home/alice/.config/hsulab HSULAB_NO_UPDATE_NOTIFIER=1 HSULAB_NO_TTY=1'
login_log="$logs/cli-login.log"
X -u alice -e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1 \
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab -e HSULAB_NO_UPDATE_NOTIFIER=1 \
  laptop hsulab auth login --device --device-name laptop > "$login_log" 2>&1 &
login_pid=$!
user_code=""
for _ in $(seq 1 30); do
  user_code=$(user_code_in "$login_log" | head -n 1)
  [ -n "$user_code" ] && break; sleep 1
done
gate "the CLI printed a sign-in code" test -n "$user_code"
gate "devportal approves device sign-in for owner-b (no passkey, dev only)" \
  X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/device/approve?user_code=$user_code&user=owner-b"
gate "CLI device sign-in completes (refresh token stored)" wait "$login_pid"
gate "CLI knows the signed-in user" X -u alice -e HSULAB_PORTAL=https://portal.hsulab.net \
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab laptop hsulab auth status

# owner-a has a passkey, so the device chain must start with the passkey: sign-in starts a pending link in the
# browser (the post-login bootstrap, cli internal/cmd/devicecmd/chain.go). Nobody signs it here: the check reads the
# words and the message, then the login is stopped.
passkey_log="$logs/passkey-owner-a.log"
X -u alice -e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1 \
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab-owner-a -e HSULAB_NO_UPDATE_NOTIFIER=1 \
  laptop hsulab auth login --device --device-name laptop-a > "$passkey_log" 2>&1 &
pk_pid=$!
pk_code=""
for _ in $(seq 1 30); do pk_code=$(user_code_in "$passkey_log" | head -n 1); [ -n "$pk_code" ] && break; sleep 1; done
[ -n "$pk_code" ] && X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/device/approve?user_code=$pk_code&user=owner-a" >/dev/null 2>&1
# The passkey link waits for a passkey that nobody signs here: read what it printed, then stop the sign-in.
for _ in $(seq 1 30); do grep -q '用 passkey 核准' "$passkey_log" && break; sleep 1; done
check "owner-a with a passkey: sign-in asks for the passkey link (zh-Hant), not a first-use root" \
  grep -q '裝置鏈必須由 passkey 開始' "$passkey_log"
check "owner-a with a passkey: the link shows six words and the code to sign with the passkey" \
  grep -q '請在瀏覽器確認這 6 個字，並用 passkey 核准' "$passkey_log"
X laptop pkill -f 'device-name laptop-a' 2>/dev/null || true
wait "$pk_pid" 2>/dev/null

check "Connect API accepts the P6 token (machine list)" X -u alice \
  -e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1 \
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab -e HSULAB_NO_TTY=1 \
  laptop hsulab connect machine list -o json

# --- 6. Enrollment: method B for machine-a, method A for machine-b and the laptop --------------
# The CLI runs as alice on the laptop. machine-a and machine-b are enrolled as root, as on real machines.
ALICE_ENV=(-e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab -e HSULAB_NO_TTY=1)
alice() { # alice [-e VAR=VALUE]... COMMAND...: run as alice on the laptop
  local extra=()
  while [ "${1:-}" = -e ]; do extra+=(-e "$2"); shift 2; done
  X -u alice "${ALICE_ENV[@]}" ${extra[@]+"${extra[@]}"} laptop "$@"
}
ADD_PID=""
enroll_a() { # enroll_a CONTAINER NAME: method A. owner-b approves with the CLI device key (approval helper).
  local ct=$1 name=$2 code="" ident
  C exec -T -e HSULAB_CONNECT=http://connect-api:8080/api/v1 "$ct" hsulab connect machine add --code --name "$name" --yes \
    >"$logs/enroll-$name-add.log" 2>&1 &
  ADD_PID=$!
  for _ in $(seq 1 30); do
    code=$(sed -n 's/^裝置代碼: //p' "$logs/enroll-$name-add.log" | head -n 1 | tr -d '\r')
    [ -n "$code" ] && break; sleep 1
  done
  ident=$(X "$ct" hsulab daemon identity 2>/dev/null)
  alice -e E2E_APPROVE_CODE="$code" -e E2E_MACHINE_IDENTITY="$ident" sh -c 'cd /tmp && ./e2e.test -test.run TestE2EApproveMethodA -test.v' \
    >"$logs/approve-$name.log" 2>&1 || true
  grep -q -- '--- PASS: TestE2EApproveMethodA' "$logs/approve-$name.log"
}
online() { [ "$(alice sh -c "hsulab connect machine list -o json | jq '[.[] | select(.online)] | length'")" -ge 3 ]; }
machine_id() { alice sh -c "hsulab connect machine list -o json | jq -r '.[] | select(.name==\"$1\") | .id'"; }
upload_policy() { # upload_policy NAME PATCH_JSON
  local id; id=$(machine_id "$1")
  alice -e E2E_POLICY_MACHINE="$id" -e E2E_POLICY_PATCH="$2" sh -c 'cd /tmp && ./e2e.test -test.run TestE2EUploadPolicy -test.v' \
    >"$logs/policy-$1.log" 2>&1
  grep -q -- '--- PASS: TestE2EUploadPolicy' "$logs/policy-$1.log"
}

enroll_a_ok=0
if check "enroll machine-a with method B (machine add --ssh from laptop)" \
  alice hsulab connect machine add --name machine-a --ssh root@machine-a; then
  enroll_a_ok=1
fi

if [ "$enroll_a_ok" = 1 ]; then
  C cp "$out/ctx/e2e.test" laptop:/tmp/e2e.test >/dev/null 2>&1
  check "install hsulabd on machine-b (root, as on a real machine)" X machine-b hsulab daemon install --yes
  check "approve and enroll machine-b with method A" enroll_a machine-b machine-b
  check "enroll machine-b with method A (machine add on machine-b completes)" wait "$ADD_PID"
  # The laptop is a machine of owner-b too: its daemon is what mounts and SSH use. Installed as alice.
  check "install hsulabd on the laptop for alice (owner recorded from SUDO_USER)" \
    X -e SUDO_USER=alice -e SUDO_UID=1000 -e SUDO_GID=1000 laptop hsulab daemon install --yes
  check "approve and enroll the laptop daemon with method A" enroll_a laptop laptop
  check "enroll the laptop daemon with method A (machine add on laptop completes)" wait "$ADD_PID"
  check "machine-a, machine-b and the laptop are all online in Connect" wait_for online 120 online
  # Services: each machine publishes a web service on 8888 (the same port on both: it must coexist).
  check "owner-b publishes web:8888 on machine-a (signed policy v2)" upload_policy machine-a \
    '{"services":[{"name":"web","protocol":"TCP","port":8888,"publicRoute":false}]}'
  check "owner-b publishes web:8888 on machine-b (signed policy v2)" upload_policy machine-b \
    '{"services":[{"name":"web","protocol":"TCP","port":8888,"publicRoute":false}]}'
  inventory_ok() {
    for m in machine-a machine-b; do alice sh -c "hsulab connect machine show $m -o json | jq -e '.inventory.cpuCores > 0'" >/dev/null || return 1; done
  }
  # Auto-mount: the laptop daemon mounts both services on loopback aliases (127.77.x.y) with hosts names.
  mounts_ready() {
    alice sh -c "hsulab connect status -o json | jq -e '[.mounts[] | select(.listening and ((.problem // \"\") == \"\"))] | length == 2'" >/dev/null 2>&1
  }
  mount_addr() { alice sh -c "hsulab connect status -o json | jq -r '.mounts[] | select(.machine==\"$1\") | .address'"; }
  curl_service() { # curl_service MACHINE EXPECTED_TEXT
    local a; a=$(mount_addr "$1")
    [ -n "$a" ] && alice curl -fsS "http://$a:8888/" | grep -q "$2"
  }
  # Connect's API as the owner: a short-lived Connect token from the Portal (the same as the CLI uses).
  connect_get() { # connect_get PATH
    alice sh -c "T=\$(hsulab api -X POST -f resource=https://connect.hsulab.net /api/v1/me/connect-token | jq -r .access_token); curl -fsS -H \"Authorization: Bearer \$T\" \"http://connect-api:8080/api/v1$1\""
  }
  metrics_ok() { # samples exist for both machines (one sample per 60 s, so this waits)
    local m id
    for m in machine-a machine-b; do
      id=$(machine_id "$m")
      connect_get "/machines/$id/metrics?range=1h" | jq -e '.samples | length >= 1' >/dev/null || return 1
    done
  }
  check "inventory of machine-a and machine-b is visible through Connect" inventory_ok
  check "metrics samples for machine-a and machine-b are served by Connect" wait_for metrics 150 metrics_ok
  check "laptop auto-mounts web.machine-a and web.machine-b (listening, no problem)" wait_for mounts 120 mounts_ready
  check "curl reaches web.machine-a on 127.77.x.y:8888 from the laptop" curl_service machine-a "hello from machine-a"
  distinct_addrs() { [ "$(mount_addr machine-a)" != "$(mount_addr machine-b)" ]; }
  check "two services on port 8888 have distinct loopback addresses" distinct_addrs
  check "machine-b web answers on 8888 at its own address (shared port)" curl_service machine-b "hello from machine-b"
  # SSH through HsuLab Connect (PROTOCOL.md 12.1, 12.1a). SSH is off by default in the policy, so the
  # owner turns it on in a signed policy version (ssh.enabled). The owner's key (out/ssh) is in root's
  # authorized_keys on the machines, so no certificate is needed (portalCert stays false).
  ssh_on_patch='{"ssh":{"enabled":true,"portalCert":false,"accountMap":[],"sharedServer":{"enabled":false,"groups":[]}}}'
  ssh_policy_on() { upload_policy machine-a "$ssh_on_patch" && upload_policy machine-b "$ssh_on_patch"; }
  check "owner turns SSH on for machine-a and machine-b (signed policy v3)" ssh_policy_on
  check "hsulab connect ssh setup writes the managed block on the laptop (alice)" alice hsulab connect ssh setup
  ssh_as_alice() { alice ssh -o BatchMode=yes -o ConnectTimeout=20 -i /e2e/ssh/id_ed25519 "$@"; }
  ssh_hostname_ok() { ssh_as_alice root@machine-a.ssh.hsulab.internal hostname 2>/dev/null | grep -qx machine-a; }
  check "ssh machine-a.ssh.hsulab.internal runs a command (ProxyCommand, no certificate)" wait_for ssh 120 ssh_hostname_ok
  check "host key of machine-a is pinned from the signed host-keys document" \
    alice sh -c "grep -q '^machine-a.ssh.hsulab.internal ssh-ed25519 ' /home/alice/.config/hsulab/ssh/known_hosts"
  ssh_machine_b_ok() { ssh_as_alice root@machine-b.ssh.hsulab.internal hostname 2>/dev/null | grep -qx machine-b; }
  check "ssh machine-b.ssh.hsulab.internal runs a command" wait_for ssh_b 60 ssh_machine_b_ok
  sftp_ok() {
    alice sh -c "printf 'put /etc/hostname /tmp/e2e-up.txt\nget /etc/hostname /tmp/e2e-dl.txt\n' | sftp -q -b - -i /e2e/ssh/id_ed25519 root@machine-a.ssh.hsulab.internal" \
      && ssh_as_alice root@machine-a.ssh.hsulab.internal 'grep -qx laptop /tmp/e2e-up.txt' \
      && alice grep -qx machine-a /tmp/e2e-dl.txt
  }
  check "sftp: put and get through the tunnel" sftp_ok

  # disable_ssh (a reduction) must cut an open SSH session and refuse new ones at once.
  connect_post() { # connect_post MACHINE_ID PATH JSON
    alice -e E2E_BODY="$3" sh -c "T=\$(hsulab api -X POST -f resource=https://connect.hsulab.net /api/v1/me/connect-token | jq -r .access_token); curl -fsS -X POST -H \"Authorization: Bearer \$T\" -H 'Content-Type: application/json' -d \"\$E2E_BODY\" http://connect-api:8080/api/v1$2" >/dev/null
  }
  open_ssh_pid=""
  alice ssh -o BatchMode=yes -i /e2e/ssh/id_ed25519 root@machine-a.ssh.hsulab.internal 'sleep 600' >/dev/null 2>&1 &
  open_ssh_pid=$!
  sleep 3
  disable_cut() {
    local id t0 t1
    id=$(machine_id machine-a)
    t0=$(date +%s.%N)
    connect_post "$id" "/machines/$id/reductions" '{"kind":"disable_ssh"}' || return 1
    t0=$(date +%s.%N)
    for _ in $(seq 1 60); do kill -0 "$open_ssh_pid" 2>/dev/null || break; sleep 0.05; done
    t1=$(date +%s.%N)
    echo "open session ended $(echo "$t1 - $t0" | bc) s after the reduction was accepted"
    # Where the time goes: the target's own cut line (UTC, ms) against the acceptance time.
    echo "accepted at $(date -u -r "${t0%.*}" +%H:%M:%S 2>/dev/null || echo "$t0"); target cut: $(docker compose -f "$here/compose.yaml" exec -T machine-a sh -c "grep 'closing stream' /var/log/hsulabd.log | tail -n 1 | cut -c1-40" 2>/dev/null)"
    ! kill -0 "$open_ssh_pid" 2>/dev/null && awk -v a="$t0" -v b="$t1" 'BEGIN { exit !((b - a) <= 2) }'
  }
  check "disable_ssh reduction cuts the open SSH session within 2 s" disable_cut
  ssh_refused_now() { ! ssh_as_alice root@machine-a.ssh.hsulab.internal true >/dev/null 2>&1; }
  check "disable_ssh refuses a new SSH login at once" wait_for ssh_refused 10 ssh_refused_now
  # A policy clears a reduction only when it is issued after the reduction (second resolution), so wait
  # a full second: the cut above is now quick enough to land in the same second.
  sleep 2
  check "signed policy v4 with SSH on clears the reduction (machine-a)" \
    upload_policy machine-a "$ssh_on_patch"
  check "SSH works again after the reduction is cleared" wait_for ssh_again 60 ssh_hostname_ok
  # Relay restart: the relay forgets every session; the daemons reconnect and re-authenticate.
  check "relay restart: relay container restarted" C restart connect-relay
  check "relay restart: all three machines reconnect and re-authenticate" wait_for online 150 online
  relay_ok_now() { ssh_hostname_ok && curl_service machine-a "hello from machine-a"; }
  check "relay restart: SSH and the web mount work again" wait_for relay_ok 120 relay_ok_now
  # UDP blocked: a daemon that cannot reach the relay over QUIC falls back to TCP within 3.5 s.
  udp_fallback() {
    X laptop iptables -A OUTPUT -p udp --dport 443 -j DROP || return 1
    local t0 t1 before
    before=$(X laptop sh -c 'wc -l < /var/log/hsulabd.log')
    t0=$(date +%s.%N)
    X laptop systemctl restart hsulabd.service || return 1
    for _ in $(seq 1 140); do
      if X laptop sh -c "tail -n +$((before+1)) /var/log/hsulabd.log | grep -q 'connected to relay'"; then
        t1=$(date +%s.%N)
        echo "udp-blocked reconnect: $(echo "$t1 - $t0" | bc) s"
        X laptop sh -c "tail -n +$((before+1)) /var/log/hsulabd.log | grep 'connected to relay'"
        X laptop iptables -D OUTPUT -p udp --dport 443 -j DROP
        awk -v a="$t0" -v b="$t1" 'BEGIN { exit !((b - a) <= 3.5) }'
        return
      fi
      sleep 0.05
    done
    X laptop iptables -D OUTPUT -p udp --dport 443 -j DROP
    return 1
  }
  check "UDP blocked: TCP fallback within 3.5 s" udp_fallback
  check "after the UDP fallback the web mount still answers" wait_for web_after_udp 60 curl_service machine-a "hello from machine-a"

  # Wildcard listeners (PROTOCOL.md 12.1a, known limitation): a local 0.0.0.0:8888 on the laptop makes
  # the loopback alias for web.machine-a:8888 fail on Linux. The mount reports it, and
  # `hsulab connect service mount web.machine-a --port 18888` moves the mount to another local port.
  wild_start() { C exec -d laptop sh -c 'exec python3 -m http.server 8888 --bind 0.0.0.0 --directory /srv/www >/var/log/wild-8888.log 2>&1'; }
  wild_up() { X laptop curl -fsS -m 3 http://127.0.0.1:8888/ >/dev/null; }
  wild_problem_ok() {
    alice sh -c "hsulab connect status -o json | jq -e '[.mounts[] | select(.machine==\"machine-a\" and .service==\"web\" and .problem==\"port_in_use_by_local_wildcard\")] | length == 1'" >/dev/null 2>&1
  }
  # Both web mounts sit on 127.77.x.y:8888 here, and Linux refuses a wildcard bind while a specific
  # address holds the port (and the reverse), so both mounts are switched off before the listener starts.
  wild_mount_on() { alice hsulab connect service unmount web.machine-a && alice hsulab connect service unmount web.machine-b && wild_start && wait_for wild 20 wild_up && alice hsulab connect service mount web.machine-a && wait_for wildp 15 wild_problem_ok; }
  check "wildcard: local 0.0.0.0:8888 listener; the web mount reports port_in_use_by_local_wildcard" wild_mount_on
  check "wildcard: hsulab connect service mount web.machine-a --port 18888 listens on the alternate port" \
    alice hsulab connect service mount web.machine-a --port 18888
  wild_alt_ok() {
    local a; a=$(mount_addr machine-a)
    alice sh -c "hsulab connect status -o json | jq -e '[.mounts[] | select(.machine==\"machine-a\" and .localPort==18888 and .listening and ((.problem // \"\")==\"\"))] | length == 1'" >/dev/null 2>&1 \
      && alice curl -fsS -m 5 "http://$a:18888/" | grep -q "hello from machine-a"
  }
  check "wildcard: the alternate port answers with machine-a's web service" wait_for wildalt 60 wild_alt_ok
  check "wildcard: stop the local listener" C exec -T laptop sh -c 'pkill -f "^python3 -m http.server 8888" || true'
  check "wildcard: machine-b web mount is switched back on" alice hsulab connect service mount web.machine-b

  # hsulab device approve: owner-b signs a second CLI device (device 2 on the laptop, its own config dir)
  # into the existing chain. Device 2 signs in with the device code, asks for a link, and the primary
  # device approves the pending request with its own key (PROTOCOL.md 12.1a, PK-1).
  DEV2_ENV=(-e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1
    -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab-device2 -e HSULAB_NO_UPDATE_NOTIFIER=1 -e HSULAB_NO_TTY=1)
  dev2() { X -u alice "${DEV2_ENV[@]}" laptop "$@"; }
  dev2_login_log="$logs/device2-login.log"
  dev2 hsulab auth login --device --device-name laptop-2 >"$dev2_login_log" 2>&1 &
  dev2_login_pid=$!
  dev2_code=""
  for _ in $(seq 1 30); do dev2_code=$(user_code_in "$dev2_login_log" | head -n 1); [ -n "$dev2_code" ] && break; sleep 1; done
  [ -n "$dev2_code" ] && X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/device/approve?user_code=$dev2_code&user=owner-b" >/dev/null 2>&1
  # owner-b's chain exists and has no device 2, so the sign-in asks for a pending link (the six words and a code).
  dev2_link_code=""
  for _ in $(seq 1 60); do
    dev2_link_code=$(link_code_in "$dev2_login_log")
    [ -n "$dev2_link_code" ] && break; sleep 1
  done
  check "device approve: the primary device approves device 2's pending link" \
    alice hsulab device approve "$dev2_link_code" --yes
  check "device approve: device 2 is linked (the sign-in completes after the link)" wait "$dev2_login_pid"
  check "device approve: device 2 now reaches Connect with its own signed chain" dev2 hsulab connect machine list -o json

  # --- owner-c: a third person without a passkey (first-use root on laptop-c, which has no daemon, so its
  # tunnels take the direct path with owner-c's own device key). Share, request/approve, shared-server
  # accounts, and revocation. (PROTOCOL.md 12.1, 12.1a.)
  C_ENV=(-e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1
    -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab-c -e HSULAB_NO_UPDATE_NOTIFIER=1 -e HSULAB_NO_TTY=1)
  connc() { X -u alice "${C_ENV[@]}" laptop-c "$@"; }
  connc_token() { connc hsulab api -X POST -f resource=https://connect.hsulab.net /api/v1/me/connect-token | jq -r .access_token; }
  connc_get() { # connc_get PATH
    local t; t=$(connc_token)
    connc sh -c "curl -fsS -H \"Authorization: Bearer $t\" \"http://connect-api:8080/api/v1$1\""
  }
  connc_post() { # connc_post PATH JSON (the body travels in an environment variable, so its quotes survive)
    local t; t=$(connc_token)
    X -u alice -e E2E_BODY="$2" -e T="$t" "${C_ENV[@]}" laptop-c sh -c 'curl -fsS -X POST -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d "$E2E_BODY" "http://connect-api:8080/api/v1'"$1"'"'
  }
  connc_login_log="$logs/owner-c-login.log"
  connc hsulab auth login --device --device-name laptop-c >"$connc_login_log" 2>&1 &
  connc_login_pid=$!
  connc_code=""
  for _ in $(seq 1 30); do connc_code=$(user_code_in "$connc_login_log" | head -n 1); [ -n "$connc_code" ] && break; sleep 1; done
  [ -n "$connc_code" ] && X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/device/approve?user_code=$connc_code&user=owner-c" >/dev/null 2>&1
  check "owner-c signs in with the device code (no passkey: first-use root)" wait "$connc_login_pid"
  OWNER_C_ID=$(connc_get /device-keys | jq -r '.userId')
  OWNER_C_ROOT=$(connc_get /device-keys | jq -r '.chainRootKeyId')
  OWNER_C_DEVICE=$(connc_get /device-keys | jq -r '.items[] | select(.kind=="CLI") | .id' | head -n 1)
  check "owner-c's chain root and device are known to Connect" \
    bash -c "[ -n '$OWNER_C_ID' ] && [ -n '$OWNER_C_ROOT' ] && [ -n '$OWNER_C_DEVICE' ]"
  connc sh -c 'test -f /home/alice/.ssh/id_c || ssh-keygen -q -t ed25519 -N "" -f /home/alice/.ssh/id_c'
  OWNER_C_PUB=$(X -u alice laptop-c cat /home/alice/.ssh/id_c.pub)
  ownerc_keys() { C exec -T -e PUB="$OWNER_C_PUB" machine-a sh -c 'printf "%s\n" "$PUB" >> /root/.ssh/authorized_keys' && C exec -T -e PUB="$OWNER_C_PUB" machine-b sh -c 'printf "%s\n" "$PUB" >> /root/.ssh/authorized_keys'; }
  check "owner-c's SSH key is authorized for root on machine-a and machine-b" ownerc_keys
  check "hsulab connect ssh setup writes the managed block for owner-c" connc hsulab connect ssh setup
  connc_ssh() { connc ssh -o BatchMode=yes -o ConnectTimeout=20 -i /home/alice/.ssh/id_c "$@"; }

  # Share (owner-b to owner-c): a signed policy with one grant on machine-a (root), portal certificates on and
  # a shared-server account map for owner-c, so the account step below runs through the certificate path.
  share_id=$(python3 -c 'import uuid;print(uuid.uuid4())')
  share_patch=$(printf '{"grants":[{"id":"%s","grantee":{"type":"user","id":"%s","chainRootKeyId":"%s"},"permissions":["VIEW","SSH"],"sshAccounts":["root","ownerc"]}],"ssh":{"enabled":true,"portalCert":true,"accountMap":[{"grantee":{"type":"user","id":"%s","chainRootKeyId":"%s"},"accounts":["ownerc"]}],"sharedServer":{"enabled":true,"groups":["users"]}}}' "$share_id" "$OWNER_C_ID" "$OWNER_C_ROOT" "$OWNER_C_ID" "$OWNER_C_ROOT")
  # The machines fetch the Portal-certificate CA from Connect (GET /ssh/ca.pub) with the default https name,
  # which the harness does not serve. The harness points their daemons at the in-cluster Connect (plain
  # HTTP, same API), as it does for the relay. Production keeps the default.
  for m in machine-a machine-b; do C exec -T -e HSULAB_CONNECT=http://connect-api:8080/api/v1 "$m" systemctl restart hsulabd.service >/dev/null 2>&1; done
  share_policy() { local id; id=$(machine_id machine-a); alice -e E2E_POLICY_MACHINE="$id" -e E2E_POLICY_PATCH="$share_patch" sh -c 'cd /tmp && ./e2e.test -test.run TestE2EUploadPolicy -test.v' >"$logs/policy-share-machine-a.log" 2>&1; grep -q -- '--- PASS: TestE2EUploadPolicy' "$logs/policy-share-machine-a.log"; }
  check "owner-b shares machine-a with owner-c (signed policy: grant, certificates, shared-server accounts)" share_policy
  ownerc_root_a_ok() { connc_ssh root@machine-a.ssh.hsulab.internal hostname 2>/dev/null | grep -qx machine-a; }
  check "owner-c reaches machine-a as root after the share" wait_for ownerc_a 120 ownerc_root_a_ok

  # Option 1 (coordinator decision): machine-b is PERSONAL, so owner-c sees it only through a VIEW-only share.
  # Without it the request endpoint answers 404 (access.go loadAccess), which is the designed behaviour.
  vshare_id=$(python3 -c 'import uuid;print(uuid.uuid4())')
  vshare_patch=$(printf '{"grants":[{"id":"%s","grantee":{"type":"user","id":"%s","chainRootKeyId":"%s"},"permissions":["VIEW"],"sshAccounts":[]}]}' "$vshare_id" "$OWNER_C_ID" "$OWNER_C_ROOT")
  check "owner-b shares machine-b with owner-c as VIEW only (signed policy)" upload_policy machine-b "$vshare_patch"

  # Shared-server account: owner-c logs in as ownerc, which the machine does not have yet. The TTY y/N prompt
  # answers y, the daemon creates the account, and the login runs.
  C cp "$here/scripts/pty_ssh.py" laptop-c:/usr/local/bin/e2e-pty-ssh >/dev/null 2>&1
  ownerc_login() { connc python3 /usr/local/bin/e2e-pty-ssh ssh -o BatchMode=yes -o ConnectTimeout=20 ownerc@machine-a.ssh.hsulab.internal id -un 2>&1 | tr -d '\r' | tee "$logs/ownerc-login.out" | grep -qx ownerc; }
  check "owner-c's login as ownerc creates the account after the TTY y/N answer, and runs" ownerc_login
  check "the account ownerc exists on machine-a" wait_for ownerc_exists 60 C exec -T machine-a id ownerc
  check "owner-b removes the account: hsulab connect machine accounts remove machine-a ownerc" \
    alice hsulab connect machine accounts remove machine-a ownerc --yes
  check "the account ownerc is gone on machine-a" wait_for ownerc_gone 90 C exec -T machine-a sh -c '! id ownerc >/dev/null 2>&1'

  # Request and approval (owner-c asks for root on machine-b; owner-b approves with the CLI device key).
  req_body=$(printf '{"machineId":"%s","permissions":["VIEW","SSH"],"sshAccounts":["root"],"durationSec":14400,"reason":"e2e request for machine-b","deviceKeyId":"%s"}' "$(machine_id machine-b)" "$OWNER_C_DEVICE")
  req_json=$(connc_post /requests "$req_body")
  REQ_ID=$(echo "$req_json" | jq -r '.id')
  check "owner-c requests SSH to machine-b" bash -c "[ -n '$REQ_ID' ] && [ '$REQ_ID' != null ]"
  # The grant binds to the requester's device key ID (KeyIDFor of its public key). owner-c's CLI prints it on laptop-c.
  C cp "$out/ctx/e2e.test" laptop-c:/tmp/e2e.test >/dev/null 2>&1
  OWNER_C_KEYID=$(connc sh -c 'cd /tmp && E2E_DEVICE_KEYID=1 ./e2e.test -test.run TestE2EDeviceKeyID -test.v' 2>/dev/null | sed -n 's/^E2E_DEVICE_KEYID_VALUE=//p' | head -n 1)
  check "owner-c's device key ID is known to the harness" bash -c "[ -n '$OWNER_C_KEYID' ]"
  # The approver's view of the request, read from the API as owner-b: the device label and words of the
  # requesterDevice, and the key ID the grant must bind (PROTOCOL.md 12.1a, BE-1). The CLI column follows later.
  check "owner-b sees owner-c's request with owner-c's device label and words (API read)" \
    alice sh -c "t=\$(hsulab api -X POST -f resource=https://connect.hsulab.net /api/v1/me/connect-token | jq -r .access_token) && curl -fsS -H \"Authorization: Bearer \$t\" 'http://connect-api:8080/api/v1/requests?role=incoming' | jq -e --arg r '$REQ_ID' --arg k '$OWNER_C_KEYID' '.items[] | select(.id==\$r and .status==\"PENDING\" and .requesterDevice.keyId==\$k and (.requesterDevice.label|length>0) and (.requesterDevice.words|split(\" \")|length==6))'"
  check "owner-b approves owner-c's request: machine requests approve (signed policy adds the grant)" \
    alice hsulab connect machine requests approve "$REQ_ID" --yes
  ownerc_root_b_ok() { connc_ssh root@machine-b.ssh.hsulab.internal hostname 2>/dev/null | grep -qx machine-b; }
  # Diagnostics for a failing check: what owner-c sees and why its ssh to machine-b is refused.
  connc hsulab connect machine list -o json >"$logs/ownerc-machines-after-approval.out" 2>&1 || true
  connc_ssh -v root@machine-b.ssh.hsulab.internal hostname >"$logs/ownerc-ssh-machine-b.out" 2>&1 || true
  check "owner-c reaches machine-b as root after the approval" wait_for ownerc_b 120 ownerc_root_b_ok

  # Revocation: owner-b revokes owner-c's share on machine-a while owner-c's session is open. The session
  # must end within 2 s of the revocation being accepted.
  revoke_cut() {
    connc sh -c ': > /tmp/rev-exit.txt'
    C exec -d -u alice -e HSULAB_CONFIG_DIR=/home/alice/.config/hsulab-c -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_NO_TTY=1 laptop-c sh -c 'ssh -o BatchMode=yes -i /home/alice/.ssh/id_c root@machine-a.ssh.hsulab.internal "sleep 600"; date -u +%s.%N > /tmp/rev-exit.txt' >/dev/null 2>&1
    sleep 4
    local gid mid t0 t1 i
    mid=$(machine_id machine-a)
    gid="$share_id"
    t0=$(date +%s.%N)
    alice sh -c "T=\$(hsulab api -X POST -f resource=https://connect.hsulab.net /api/v1/me/connect-token | jq -r .access_token); curl -fsS -X POST -H \"Authorization: Bearer \$T\" http://connect-api:8080/api/v1/machines/$mid/grants/$gid/revoke >/dev/null" || return 1
    t1=$(date +%s.%N)
    for i in $(seq 1 100); do connc sh -c 'test -s /tmp/rev-exit.txt' 2>/dev/null && break; sleep 0.05; done
    echo "revoked, owner-c's session ended $(echo "$(date +%s.%N) - $t1" | bc) s after the revocation was accepted" | tee -a "$logs/revocation-cut.log"
    awk -v a="$t1" -v b="$(date +%s.%N)" 'BEGIN { exit !((b - a) <= 2) }'
  }
  check "revoking owner-c's grant cuts owner-c's open SSH session within 2 s" revoke_cut

  # HTTP route (D12): the relay's Traefik listener takes a request with X-HsuLab-Route, strips that header and
  # forwards to a publicRoute service. An unflagged service is refused. Routes come from Portal P1 machineRoutes.
  C cp "$here/images/echo.py" machine-a:/srv/e2e-echo.py >/dev/null 2>&1
  C exec -d machine-a python3 /srv/e2e-echo.py 8889
  check "owner-b flags machine-a's echo:8889 as a public route (signed policy: services)" \
    upload_policy machine-a '{"grants":[],"services":[{"name":"web","protocol":"TCP","port":8888,"publicRoute":false},{"name":"echo","protocol":"TCP","port":8889,"publicRoute":true}]}'
  ROUTE_OK_ID=11111111-2222-4333-8444-555555555555
  ROUTE_REFUSED_ID=66666666-7777-4888-8999-aaaaaaaaaaaa
  route_publish() { # route_publish ROUTE_ID MACHINE_ID SERVICE
    X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/route?routeId=$1&machineId=$2&service=$3&host=$3.hsulab.test" >/dev/null
  }
  publish_routes() { route_publish $ROUTE_OK_ID "$(machine_id machine-a)" echo && route_publish $ROUTE_REFUSED_ID "$(machine_id machine-a)" web; }
  check "Portal publishes P1 machineRoutes for echo (publicRoute) and web on machine-a (not flagged)" publish_routes
  route_via_traefik() { # route_via_traefik ROUTE_ID -> body on stdout, status on stderr
    X laptop curl -s -o /tmp/route-body.txt -w '%{http_code}' -H "X-HsuLab-Route: $1" http://connect-relay:8080/
  }
  route_ok() { [ "$(route_via_traefik $ROUTE_OK_ID 2>/dev/null)" = 200 ]; }
  check "the public route answers through the relay's Traefik listener (X-HsuLab-Route)" wait_for route_ok 90 route_ok
  route_header_stripped() { X laptop curl -s -H "X-HsuLab-Route: $ROUTE_OK_ID" http://connect-relay:8080/ | jq -e '[.headers | keys[] | ascii_downcase] | index("x-hsulab-route") == null' >/dev/null; }
  route_refused() { X laptop curl -s -w '\n%{http_code}\n' -H "X-HsuLab-Route: $ROUTE_REFUSED_ID" http://connect-relay:8080/ >"$logs/route-refused.out" 2>&1; [ "$(tail -n 1 "$logs/route-refused.out")" = 403 ]; }
  check "the relay strips X-HsuLab-Route before the upstream sees the request" route_header_stripped
  check "an unflagged service is refused (403 route_not_public)" wait_for route_refused 60 route_refused

  # --- LAB: machine-c is enrolled as LAB by an administrator (owner-b, devportal admin). Join tokens are created by
  # `hsulab connect machine join-token`, but the CLI cannot redeem them yet (enroll*.go, T-B5), so this check enrolls by
  # method B as an administrator. owner-c sees the machine as request-only; an administrator signer approves
  # owner-c's request with the CLI, and owner-c then has the permission.
  lab_online() { alice sh -c "hsulab connect machine list -o json | jq -e '.[] | select(.name==\"machine-c\" and .online)'" >/dev/null 2>&1; }
  check "owner-b (administrator) enrolls machine-c as LAB (machine add --ssh --kind LAB)" \
    alice hsulab connect machine add --name machine-c --ssh root@machine-c --kind LAB --yes
  check "machine-c is online in Connect" wait_for lab_c_online 120 lab_online
  connc_lab_request_only() { connc hsulab connect machine list -o json | jq -e '.[] | select(.name=="machine-c") | (.kind=="LAB" and .mine==false and .permissions==[])' >/dev/null; }
  check "owner-c sees machine-c (LAB) with no permissions: 請求存取 only" wait_for lab_request_only 60 connc_lab_request_only
  lab_body=$(printf '{"machineId":"%s","permissions":["VIEW"],"durationSec":3600,"reason":"e2e LAB request","deviceKeyId":"%s"}' "$(machine_id machine-c)" "$OWNER_C_DEVICE")
  LAB_REQ=$(connc_post /requests "$lab_body" | jq -r '.id')
  check "owner-c requests VIEW on machine-c" bash -c "[ -n '$LAB_REQ' ] && [ '$LAB_REQ' != null ]"
  check "administrator approves owner-c's LAB request with machine requests approve" \
    alice hsulab connect machine requests approve "$LAB_REQ" --yes
  connc_lab_view() { connc hsulab connect machine list -o json | jq -e '.[] | select(.name=="machine-c") | (.permissions | index("VIEW") != null)' >/dev/null; }
  check "owner-c sees machine-c with VIEW after the approval" wait_for lab_view 60 connc_lab_view
  check "owner-c's outgoing request is APPROVED" connc sh -c "hsulab connect machine requests list --outgoing -o json | jq -e --arg r '$LAB_REQ' '.[] | select(.id==\$r and .status==\"APPROVED\")'"

  # machine remove: the laptop drops the removed machine's names, loopback alias and mount state.
  mb_addr=""
  mb_before() { mb_addr=$(mount_addr machine-b); [ -n "$mb_addr" ]; }
  check "machine remove: machine-b is mounted before the removal" mb_before
  check "machine remove machine-b (owner)" alice hsulab connect machine remove machine-b --yes
  mb_gone() {
    ! X laptop grep -q 'web.machine-b.hsulab.internal' /etc/hosts \
      && ! X laptop sh -c "ip -4 addr show lo | grep -q '$mb_addr/'" \
      && ! X laptop grep -q 'machine-b' /var/lib/hsulabd/forwards.json
  }
  check "machine remove: hosts block, loopback alias and mount state of machine-b are gone" wait_for mbgone 90 mb_gone
else
  for step in "enroll machine-b with method A" "both machines online with inventory and metrics" \
    "laptop mounts web.machine-a.hsulab.internal on 127.77.x.y:8888" "two services on one port" \
    "ssh machine-a.ssh.hsulab.internal runs a command" "sftp works" "share + request/approve" \
    "revocation cuts an open SSH session within 2 s" "disable_ssh takes effect immediately" \
    "relay restart: daemons reconnect and re-authenticate" "UDP blocked: TCP fallback within 3.5 s" \
    "HTTP route via relay Traefik with X-HsuLab-Route" "machine accounts removal round trip" \
    "machine remove cleans hosts block and lo/state files"; do
    block "$step" "depends on enrollment (machine add --ssh failed; see the enrollment FAIL above)"
  done
fi
# --- 7. Guided `machine add` (no flags), Linux, as non-root users ----------------------------------------
# The guided containers are not root. labop has passwordless sudo, so the sudo re-exec of the daemon steps runs
# for real. pwuser's sudo asks for a password, so Ctrl-C can be sent at that prompt. DISPLAY makes a browser count
# as available, so the guided menu offers "this computer" (without it, a headless computer gets the code enrollment).
# The pty driver answers the prompts and records the transcript (scripts/pty_guided.py). Each container first
# signs in as owner-b with a device code. owner-b has a chain without this container's key, so the sign-in also
# starts a pending link, which the primary device (alice on the laptop) approves.
GUIDED_ENV=(-e HSULAB_PORTAL=https://portal.hsulab.net -e HSULAB_CONNECT=http://connect-api:8080/api/v1
  -e HSULAB_CREDENTIAL_STORE=file -e HSULAB_NO_UPDATE_NOTIFIER=1 -e DISPLAY=:99)
guided_signin() { # guided_signin CONTAINER USER
  local ct=$1 u=$2 log="$logs/guided-$1-signin.log" code link pid
  C exec -T -u "$u" -e HSULAB_CONFIG_DIR="/home/$u/.config/hsulab" "${GUIDED_ENV[@]}" "$ct" \
    hsulab auth login --device --device-name "$ct" >"$log" 2>&1 &
  pid=$!
  for _ in $(seq 1 30); do code=$(user_code_in "$log" | head -n 1); [ -n "$code" ] && break; sleep 1; done
  [ -n "$code" ] && X laptop curl -fsS -X POST "https://portal.hsulab.net/dev/device/approve?user_code=$code&user=owner-b" >/dev/null 2>&1
  for _ in $(seq 1 60); do
    link=$(link_code_in "$log")
    [ -n "$link" ] && break; sleep 1
  done
  [ -n "$link" ] && alice hsulab device approve "$link" --yes >/dev/null 2>&1
  wait "$pid"
}
guided_run() { # guided_run CONTAINER USER SCENARIO: the driver writes the transcript to stdout
  local ct=$1 u=$2 sc=$3
  C exec -T -u "$u" -w "/home/$u" -e HOME="/home/$u" -e HSULAB_CONFIG_DIR="/home/$u/.config/hsulab" "${GUIDED_ENV[@]}" "$ct" \
    python3 /usr/local/bin/e2e-guided "$sc" > "$logs/guided-$sc.transcript" 2>&1
  local rc=$?
  cat "$logs/guided-$sc.transcript" >> "$logs/guided-$sc.all" 2>/dev/null
  return $rc
}
for ct in guided-op guided-collide guided-pw; do
  C cp "$here/scripts/pty_guided.py" "$ct:/usr/local/bin/e2e-guided" >/dev/null 2>&1
done
check "guided container: labop runs sudo without a password" C exec -T -u labop guided-op sudo -n true
check "guided-op signs in as owner-b (device code; the pending link approved from the laptop)" guided_signin guided-op labop
check "guided: no flags, this computer, default name, 已加入 (real sudo re-exec as labop)" \
  guided_run guided-op labop happy
check "guided: the menu offers this computer, the rights line prints, and the name is the default" \
  grep -q '機器名稱 (guided-op)' "$logs/guided-happy.transcript"
check "guided: hsulabd runs after the enrollment" C exec -T guided-op sh -c 'pgrep -f "[h]sulab daemon run" >/dev/null'
check "guided: owner-b lists guided-op" alice sh -c "hsulab connect machine list -o json | jq -e '.[] | select(.name==\"guided-op\")'"

check "guided-collide signs in as owner-b (device code; the pending link approved from the laptop)" guided_signin guided-collide labop
check "guided: the default name machine-a is taken, so -2 is suggested and accepted (已加入 machine-a-2)" \
  guided_run guided-collide labop collide
check "guided: the taken name is reported in zh-Hant before enrollment" \
  grep -q '機器名稱 machine-a 已被使用，建議 machine-a-2' "$logs/guided-collide.transcript"

check "guided-pw signs in as pwuser (device code; the pending link approved from the laptop)" guided_signin guided-pw pwuser
guided_ctrlc() { guided_run guided-pw pwuser ctrlc; rc=$?; grep -q '已取消，沒有變更' "$logs/guided-ctrlc.transcript" && [ "$rc" -ne 2 ]; }
check "guided: Ctrl-C at the sudo password prompt cancels with 已取消，沒有變更 (SIGINT to the process group)" guided_ctrlc
check "guided: no daemon remains after the Ctrl-C (no process, no unit, no binary install)" \
  C exec -T guided-pw sh -c '! pgrep -f "[h]sulab daemon run" >/dev/null && [ ! -e /etc/systemd/system/hsulabd.service ]'

# --- 8. method A (`machine add --code`) and the CLI's own output ------------------------------------------
check "machine add --code (machine-b) printed the device code and the machine words" \
  grep -q '機器六個字' "$logs/enroll-machine-b-add.log"

echo
echo "Summary: pass=$pass fail=$fail blocked=$blocked"
[ "$fail" -eq 0 ]
