#!/usr/bin/env bash
# The one CI entry point (mise run ci): the same on a laptop and in GitHub Actions. It starts a disposable PostgreSQL 17
# (the production major) on a free port that Docker picks, or on CI_PG_PORT when set, runs `mise run check` with the
# database tests enabled, and removes the container. The password is a throwaway value for that container.
set -euo pipefail

name="connect-ci-pg-$$-$RANDOM"
password="connect-ci-only"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

# Let Docker pick a free port from a range outside the reserved local stack ports.
publish="127.0.0.1:49152-55431:5432"
if [ -n "${CI_PG_PORT:-}" ]; then
  case "$CI_PG_PORT" in
    3001|3002|5174|55432|32772|32773|59000)
      echo "CI_PG_PORT belongs to another local stack" >&2
      exit 1
      ;;
  esac
  publish="127.0.0.1:${CI_PG_PORT}:5432"
fi
# The database is disposable: its data lives in memory and nothing is flushed, so tests never write the SSD.
docker run -d --rm --name "$name" --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=connect -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=connect_test \
  -p "$publish" postgres:17-alpine \
  -c fsync=off -c synchronous_commit=off -c full_page_writes=off >/dev/null
port=$(docker port "$name" 5432/tcp | head -n1 | sed 's/.*://')

for _ in $(seq 1 60); do
  if docker exec "$name" pg_isready -U connect -d connect_test -h 127.0.0.1 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec "$name" pg_isready -U connect -d connect_test -h 127.0.0.1 >/dev/null

export CONNECT_TEST_DATABASE_URL="postgres://connect:${password}@127.0.0.1:${port}/connect_test?sslmode=disable"
echo "ci: PostgreSQL 17 on 127.0.0.1:${port}"
mise run check

# The standalone service shares the CLI's userspace WireGuard implementation.
go test -race -tags connect2 -run '^TestEdgeService' ./internal/relay ./cmd/hsulab-edge

# Link the same standalone Linux binary used by the optional edge target.
CGO_ENABLED=0 GOOS=linux go build -tags connect2 -trimpath -ldflags="-s -w" -o /dev/null ./cmd/hsulab-edge
