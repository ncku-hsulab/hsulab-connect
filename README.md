# HsuLab Connect

HsuLab Connect lets lab members reach machines that have no public address: publish a service, share a machine
with people or roles, and log in with SSH, without opening a firewall. This repository is the server side:

- **connect-api** (`connect.hsulab.net`): machines, enrollment, signed documents, shares, access requests, SSH
  certificates and audit, stored in its own PostgreSQL database `connect`.
- **connect-relay** (`relay.hsulab.net`): one multiplexed connection per machine over QUIC, TCP or WebSocket, which
  carries end-to-end encrypted streams between users and machines.

The machine side is `hsulabd`, the daemon in [hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli). The wire
protocol, signed-document rules and the browser web terminal are in the public module
[hsulab-connect-protocol](https://github.com/ncku-hsulab/hsulab-connect-protocol). Users manage Connect in the
Portal dashboard and with the `hsulab` CLI.

## Security model

- **The machine decides.** Connect and the relay store and forward documents and enforce coarse limits. They never
  produce a policy, share or device-link signature. Access increases on a personal machine must be signed by the
  owner's Passkey-rooted device chain, and `hsulabd` verifies them against keys it has pinned.
- **Reductions are immediate.** Revoking a share, a device or a user, turning off SSH and similar changes are one
  model, the access change. They need no signature, end live streams at the relay and are replayed to machines on
  every reconnect.
- **End to end.** Forwards and SSH use Noise IK between the user's device (or browser tab) and the machine. The
  relay carries ciphertext.
- **Administrators** are a Portal role, learned from Portal's signed directory snapshot. On lab machines current
  administrators get root; on personal machines only when the owner allows it.

The full design, threat model and accepted risks: [Security whitepaper](docs/SECURITY-WHITEPAPER.en.md)
([繁體中文](docs/SECURITY-WHITEPAPER.md)). The protocol, every limit and every decision are recorded in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## Features

### Machines and enrollment

- Three ways to enroll: from a computer over SSH, by a 10-character code shown on the machine (method A, with six
  fingerprint words to compare), and lab bulk enrollment with a signed join token.
- The owner approves an enrollment with a signed `hsulab.enrollment-approval/1` that carries the first machine
  policy.
- Machine kinds: **personal** (one owner) and **lab** (current Portal administrators). Handover to another member or
  to the lab is one signed policy version, accepted by the new owner first when it is a person.
- Machines report inventory, metrics, service state and command results as plain protobuf frames on their mTLS
  connection; SSH host keys and grant notices stay signed by the machine key. Hardware facts never include serial
  numbers, UUIDs or MAC addresses.
- Management commands are info, update, restart and remove. There is no remote command execution.

### Policies and the device chain

- Each machine has a hash-chained, versioned policy (`hsulab.machine-policy/1`): shares, services, SSH, local
  accounts and whether administrators are allowed.
- Each user has an append-only device chain rooted in a Passkey. CLI computers and browser session keys are added
  only by a key already in the chain; Connect stores the links and never creates one.
- Browser session keys sign routine changes during a Passkey sign-in; high-risk documents need a Passkey within
  10 minutes (`PROTOCOL.md` §12.3, §12.11, §12.18).

### Shares, requests and access changes

- Shares to people or roles with view, forward or SSH rights and optional expiry; access requests with approve,
  deny and a short undo window; signing requests answered on another device.
- Every reduction is one row in `access_changes` and one feed item (`internal/accesschange`, `PROTOCOL.md` §12.15).
  Grant expiry is recorded the same way, so it also ends live streams.
- Pending decisions (access requests, signing requests, device links, account confirmations) share one state
  machine (`internal/pending`, §12.16). Access views are computed on read from the database (§12.17).

### SSH and the web terminal

- `POST /ssh/certificates` issues one-hour OpenSSH user certificates bound to the requesting device key (key ID
  `userId:grantId:<device key>`). MACHINE keys never get a certificate. The CA key is sealed with AES-256-GCM.
- The relay's browser endpoint carries the web terminal: SSH over Noise, run in the browser as WebAssembly. A
  terminal key works for one machine, opens streams only within 10 minutes of issue and lasts at most 8 hours.
  Connect API pushes changes to the terminal edge over one scoped mTLS stream per replica. The edge
  rechecks pending hellos as keys arrive. No browser request triggers a directory fetch. Unknown keys and bad signatures
  share the same bounded wait and refusal.

### Relay

- Transports: QUIC on UDP 443, TLS 1.3 over TCP 443 (SNI passthrough), and WebSocket; clients race them and
  remember the winner per network.
- mTLS with self-signed client certificates; the relay pins active machine and device keys from connect-api.
- Pre-authentication limits (audit F1–F11, `PROTOCOL.md` §12.21): QUIC Retry, a bounded admission table, exponential
  blocks after failed handshakes, frame and header caps, control-message rate limits, per-machine, per-user and
  per-device stream ceilings.
- Published HTTP routes: Traefik checks access with the Portal gateway, then the relay carries the request to the
  machine. `Set-Cookie` from a route loses its `Domain` attribute.

### Portal bridge

connect-api reads Portal's signed directory (members, roles, administrators, chain roots, revocations) and sends
notifications, route leases and machine changes back through the scoped bridge endpoints P1–P10
(`PROTOCOL.md` §6). It calls no other Portal endpoint. Portal's tokens are verified locally against its JWKS.

### Observability

The relay serves Prometheus metrics (stream counts, per-machine connection state, per-machine and per-user traffic)
and `GET /healthz` on an internal listener (`HSULAB_RELAY_METRICS_ADDR`, default `:9100`). connect-api serves machine,
user and route lookup metrics on `CONNECT_METRICS_ADDR` (default `127.0.0.1:9101`). The exported metric families are
listed in [deploy/metrics](deploy/metrics); see also [Relay traffic metrics](docs/PROTOCOL.md#129-relay-traffic-metrics).

## Repository layout

| Path | Contents |
|---|---|
| `cmd/hsulab-connect` | Entry point: `api`, `relay` and `migrate` |
| `api/openapi.yaml` | HTTP contract (OpenAPI 3.1); generates `internal/api/gen` |
| `db/migrations`, `db/queries` | goose migrations and sqlc queries; generate `internal/store/db` |
| `internal/api` | connect-api handlers |
| `internal/relay`, `internal/transportserver` | Relay hub, feed, streams and limits; QUIC, TCP and WebSocket listeners, admission, mTLS identity |
| `internal/accesschange`, `internal/pending`, `internal/accessview` | Access changes, pending decisions, access views |
| `internal/auth`, `internal/directory`, `internal/devicechain`, `internal/sshca` | Token checks, the Portal directory, chain verification, the SSH CA |
| `internal/portalsync`, `internal/notifybridge` | Portal bridge: directory stream and outbox |
| `internal/retention` | Expiry and 30-day retention jobs |
| `deploy/k8s`, `deploy/local` | What the image needs in Kubernetes; a local end-to-end harness (development only) |
| `docs/PROTOCOL.md` | Protocol, API, limits and decisions |

## Development

Tools are pinned in `mise.toml`; install them project-locally with `mise install`.

| Command | What it does |
|---|---|
| `mise run ci` | The CI entry point: a disposable PostgreSQL 17, then `mise run check` with the database tests. Run it before every push. |
| `mise run check` | Lint, vet, race tests, and a check that generated code is current |
| `mise run generate` | Regenerate API types (`oapi-codegen`) and store code (`sqlc`) |
| `mise run e2e-local` | Local end-to-end stack with the real binaries in Docker (development only; see `deploy/local/README.md`) |

Generated files (`internal/api/gen`, `internal/store/db`) are never edited by hand. Protobuf code and test vectors
are generated in the protocol module, which this repository requires at a pinned version.

Dependencies beyond the standard library are kept few: `fxamacker/cbor` (strict COSE key parsing), `jackc/pgx`,
`google/uuid`, `oapi-codegen/runtime` and `google.golang.org/protobuf`. JCS is implemented in the protocol module
because the signed documents need only its integer subset.

## Release and deployment

`./release.sh vX.Y.Z` tags a commit whose main CI passed. The release workflow builds one distroless image
(`ghcr.io/ncku-hsulab/hsulab-connect`, roles `api` and `relay`), signs its digest and the release metadata with
Sigstore keyless signing, and publishes the metadata. The cluster verifies the signatures, backs up, runs
`hsulab-connect migrate`, then updates the API and relay. GitHub Actions holds no cluster or NAS credential. The
production manifests live in the Portal repository; [deploy/k8s/README.md](deploy/k8s/README.md) lists what the
image needs.

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md). Never log keys, tokens, signatures or secrets;
tests use public, test-only vectors.
