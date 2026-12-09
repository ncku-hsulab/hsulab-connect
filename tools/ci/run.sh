#!/usr/bin/env bash
# The one CI entry point (mise run ci): the same on a laptop and in GitHub Actions. It starts a disposable PostgreSQL 17
# (the production major) on a free port that Docker picks, or on CI_PG_PORT when set, runs `mise run check` with the
# database tests enabled, and removes the container. The password is a throwaway value for that container.
set -euo pipefail

name="connect-ci-pg-$$-$RANDOM"
password="connect-ci-only"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

publish="127.0.0.1::5432"
if [ -n "${CI_PG_PORT:-}" ]; then
  publish="127.0.0.1:${CI_PG_PORT}:5432"
fi
docker run -d --rm --name "$name" \
  -e POSTGRES_USER=connect -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=connect_test \
  -p "$publish" postgres:17-alpine >/dev/null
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
