# CI and releases

Run `mise run ci` before pushing. It starts disposable PostgreSQL on a free port and runs lint, vet,
`go test -race ./...` and generated-code checks.

GitHub Actions saves `GOCACHE` and `GOMODCACHE` by OS, architecture, Go version, `go.sum` and commit.
It falls back to the latest cache for the same dependencies, then for the same toolchain.
Go reports reusable race-test results as `(cached)`. A fresh database URL makes the PostgreSQL tests
run against the current fixture.
