package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// migrateSession is what the migrate role sets for its own connections. Migrations can take long
// statements (index builds, table rewrites) that the API's statement timeout would cut, so the timeout is
// off here. A lock wait is bounded instead, so that a blocked migration fails loudly.
var migrateSession = map[string]string{
	"statement_timeout": "0",
	"lock_timeout":      "30s",
}

// runMigrate applies the database migrations once and returns. It is idempotent: goose applies only what
// is pending, so a second run changes nothing. A failure returns an error, and the process exits nonzero.
// The deployment runs it before the API is updated (PROTOCOL.md section 7).
func runMigrate(ctx context.Context, getenv func(string) string, stderr io.Writer) error {
	dsn := strings.TrimSpace(getenv("CONNECT_DATABASE_URL"))
	if dsn == "" {
		return errors.New("CONNECT_DATABASE_URL is required")
	}
	dir := strings.TrimSpace(getenv("CONNECT_MIGRATIONS_DIR"))
	if dir == "" {
		dir = defaultMigrations
	}
	log := newLogger(stderr, strings.TrimSpace(getenv("CONNECT_LOG_LEVEL")))
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := store.MigrateWithSession(ctx, dsn, os.DirFS(dir), migrateSession); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	log.Info("migrations applied (no-op when the schema is current)", "dir", dir)
	return nil
}
