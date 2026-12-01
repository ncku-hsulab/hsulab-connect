# Local end-to-end harness (DEV ONLY)

`mise run e2e-local` builds the real binaries into containers and runs `scripts/e2e.sh` against a Portal
stand-in (`tools/devportal`). Results go to `out/results.txt` and `out/logs/`.

## Never reach production

Two test runs once reached production by accident (a sudo re-exec that dropped `HSULAB_*`, and a
container on a network without the `portal.hsulab.net` alias). These rules are permanent, for every
e2e run and every manual walk that uses production hostnames inside Docker:

- **Networks are `internal: true`.** Containers have no route out of Docker, so a missing alias fails
  closed. Never remove this; if a scenario needs another network, make it internal too and give it the
  same aliases (`portal.hsulab.net`, `relay.hsulab.net`, `connect.hsulab.test`).
- **Pre-flight gates abort the run before any sign-in** if any client container resolves
  `portal.hsulab.net` or `relay.hsulab.net` outside Docker, or can reach the Internet
  (`140.116.167.101`, `1.1.1.1`).
- **Never edit the host's `/etc/hosts`** or DNS for a test.
- A manual walk with its own compose project must copy both rules (internal networks and the gates).

## Running alongside other work

- Each run uses its own compose project and image tags: `E2E_PROJECT` (default `hsulab-e2e-<epoch>`).
- Stop only the processes and the project you started. Never use a broad `pkill`.
- `E2E_KEEP=1` leaves the stack up for inspection; `docker compose -p <project> down -v` removes it.
- Sign-in failures abort immediately (`gate` in `scripts/e2e.sh`) instead of timing out.
