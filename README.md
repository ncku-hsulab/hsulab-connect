# HsuLab Connect

Machine control plane, tunnel relay and signed-document core for HsuLab machines. It is the server
side of `hsulabd` (the daemon in `hsulab-cli`) and of the HsuLab Connect section of the Portal dashboard.

Status: phase C0 (contracts). The API and relay commands are stubs. The protocol is in
[docs/PROTOCOL.md](docs/PROTOCOL.md) and the design source is the planning document referenced there.

## Layout

| Path | Contents |
|---|---|
| `cmd/hsulab-connect` | entry point: `api` and `relay` subcommands (stubs in C0) |
| `api/openapi.yaml` | Connect HTTP contract (OpenAPI 3.1) → `internal/api/gen` |
| `db/migrations` | goose migrations for the `connect` database |
| `db/queries` | sqlc queries → `internal/store/db` |
| `internal/transportserver` | relay side of the transports: QUIC, TCP and WebSocket listeners, source admission, mTLS identity check, certificate reloader |
| `internal/relay`, `internal/api` | relay and API roles (use the protocol module below) |

The wire protocol packages are in the public module `github.com/ncku-hsulab/hsulab-connect-protocol`
(`pkg/jcs`, `pkg/policy`, `pkg/noise`, `pkg/transport` client side, `pkg/wordlist`, `proto/hsulab/connect/v1`,
the test vectors in `testdata/vectors` and `tools/genvectors`). This repository requires it at a pinned
version; `go.mod` has a temporary `replace` to a sibling checkout until the version is published.
| `docs/PROTOCOL.md` | wire protocol, signed documents, Portal and internal APIs, open questions |

## Commands

Tools are pinned in `mise.toml`. Install them project-locally with `mise install`.

| Command | What it does |
|---|---|
| `mise run generate` | regenerate API types and store code |
| `mise run check` | lint, vet, test, and verify that generated code is current (what CI runs) |
| `mise run test` | `go test -race ./...` |
| `mise run lint` | `golangci-lint run` |
| `go run ./tools/genvectors testdata/vectors` | regenerate test vectors |

## Dependencies

- `github.com/fxamacker/cbor/v2`: parses passkey COSE_Key structures with strict duplicate-key and
  unknown-field checks. Hand-written CBOR parsing is not worth the risk.
- `github.com/jackc/pgx/v5`: driver used by the sqlc-generated store.
- `github.com/google/uuid`: UUID type for the generated store.
- `github.com/oapi-codegen/runtime`: runtime for the generated API types.
- `google.golang.org/protobuf`: protobuf runtime for generated code.
- Tools (go.mod `tool` directives): oapi-codegen v2.9.0 (same version as `hsulab-cli`), sqlc, protoc-gen-go.
- Protobuf code and buf moved to the protocol module.

JCS is implemented in the protocol module (`pkg/jcs`) rather than taken from a library. The available RFC 8785 Go
packages have no tagged releases, and the signed documents only need the integer subset described there.

## Security notes

- The server never produces a policy signature. Authorization of machine access happens on the
  machine (`hsulabd`), using signatures it verifies with its own pinned keys.
- No secret is stored in this repository. Test vector keys are derived from public labels and are
  marked as test-only.
- Keep the README and `docs/PROTOCOL.md` in sync with the contracts. Generated files are not edited by hand.

## Prometheus

The relay exposes `relay_streams_open`, per-machine connection status and per-machine and per-user
traffic metrics at internal `GET /metrics` (`HSULAB_RELAY_METRICS_ADDR`, default `:9100`). Connect-api exposes machine, user
and route lookup metrics at internal `GET /metrics` (`CONNECT_METRICS_ADDR`, default
`127.0.0.1:9101`). The relay's metrics listener also serves `GET /healthz` (`200 ok` while serving, `503` otherwise) for probes.
[Metric families and scrape setup](docs/PROTOCOL.md#129-relay-traffic-metrics).
