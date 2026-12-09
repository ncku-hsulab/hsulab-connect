# Kubernetes deployment (HsuLab Connect)

This repository produces one image, `ghcr.io/ncku-hsulab/hsulab-connect`, with two roles chosen by its argument: `api` (connect-api) and `relay` (connect-relay). The image is distroless and has no shell.

The production manifests, Flux delivery, receiver steps, Secrets, DNS and the operator runbook live in the Portal repository: `deploy/k8s/connect.mjs`, `deploy/k8s/connect-release.sh`, and the "HsuLab Connect" section of `deploy/k8s/README.md` in `hsulab-portal`. This directory describes only what the image needs.

## Release contract

- `.github/workflows/release.yml` builds `linux/amd64`, pushes `hsulab-connect:vX.Y.Z`, and publishes release metadata to `hsulab-connect-release` with `stable`, using the same schema the Portal receiver validates (`repo`, `version`, `image`, `dashboard: ""`, `actor`, `releaseID`, `revision`).
- Publication is gated by the `production` environment variable `PRODUCTION_DEPLOY_ENABLED`. Actions holds no cluster, NAS or SSH credential.
- `./release.sh vX.Y.Z --dry-run` checks that main CI passed for the exact commit before tagging.

## Image inputs and roles

| Setting | Used by | Source |
|---|---|---|
| `CONNECT_METRICS_ADDR` | api | set to `:9101` for private Prometheus scraping |
| `CONNECT_DATABASE_URL` | api, migration Job | `connect-runtime` Secret |
| `HSULAB_PORTAL_BRIDGE_TOKEN` | api | `connect-portal-bridge` Secret (Portal operator path) |
| `CONNECT_ACTION_TOKEN_KEY`, `CONNECT_SSH_CA_SEAL_KEY` | api | `connect-runtime` Secret |
| `HSULAB_RELAY_*` | relay | mounted cert-manager Secrets, `/tls/*` |
| `HSULAB_PORTAL_BRIDGE_URL` | api | in-cluster Portal API (falls back to `CONNECT_PORTAL_ORIGIN`) |
| `/migrations` | migration Job (`hsulab-connect migrate`) | image |

The relay's browser endpoint (web terminal, `docs/PROTOCOL.md` 12.8) is off unless `HSULAB_RELAY_BROWSER_ADDR` is set (for example `:8090`, plain HTTP, path `/v1/browser` only). apps-wan Traefik terminates TLS for `connect.hsulab.net` and routes `/v1/browser` there. `HSULAB_RELAY_BROWSER_ORIGINS` is required with it: a comma list of exact `Origin` values (production `https://portal.hsulab.net`). The client address is read from `X-Forwarded-For` only when the peer is in `HSULAB_RELAY_PROXY_TRUSTED_CIDRS`, the same list that trusts PROXY headers on TCP 443.

The WebSocket tunnel (`docs/PROTOCOL.md` 8.1a, for clients behind TLS-inspecting proxies) is off unless `HSULAB_RELAY_TUNNEL_ADDR` is set (for example `:8091`, plain HTTP, path `/v1/tunnel` only). apps-wan Traefik terminates the outer TLS for `connect.hsulab.net` and routes `/v1/tunnel` there. `HSULAB_RELAY_TUNNEL_CERT_FILE` and `HSULAB_RELAY_TUNNEL_KEY_FILE` are required with it: the relay's inner certificate for `relay.hsulab.net`, signed by the tunnel CA the clients pin (made with `go run ./tools/tunnelcert leaf` in hsulab-connect-protocol; the CA key is in the owner's login Keychain as `net.hsulab.connect-tunnel-ca`). Client addresses come from `X-Forwarded-For` under the same trusted-proxy rule as the browser endpoint.

`hsulab-connect migrate` runs the goose migrations once and sets `statement_timeout=0` for its session. The Portal release Job calls it. Serving pods never migrate (`CONNECT_MIGRATE=false`). The image also needs PROXY v2 parsing on the relay TCP listener, the `HSULAB_PORTAL_BRIDGE_URL` client, and `X-HsuLab-Route` handling on `:8080`.

For Prometheus, declare a named metrics container port on connect-api and scrape HTTP `/metrics` on
that port through a PodMonitor or a dedicated ClusterIP Service and ServiceMonitor. Allow ingress from
Prometheus to TCP 9101 in the API NetworkPolicy and retain the API's mTLS access to
`CONNECT_RELAY_INTERNAL_URL` for live user IDs. The public connect-api Service and ingress only need
the public API listener.
