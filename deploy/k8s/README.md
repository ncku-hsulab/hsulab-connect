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
| `CONNECT_DATABASE_URL` | api, migration Job | `connect-runtime` Secret |
| `HSULAB_PORTAL_BRIDGE_TOKEN` | api | `connect-portal-bridge` Secret (Portal operator path) |
| `CONNECT_ACTION_TOKEN_KEY`, `CONNECT_SSH_CA_SEAL_KEY` | api | `connect-runtime` Secret |
| `HSULAB_RELAY_*` | relay | mounted cert-manager Secrets, `/tls/*` |
| `/migrations` | migration Job (`hsulab-connect migrate`) | image |

The migration subcommand is required by the Portal release sequence. It is not yet implemented, so the first production release waits on it (see the Portal runbook).
