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
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// migrateConnectWait bounds how long migrate waits for the database to accept a connection. A new pod's
// first packets can be refused until the cluster's network policy controller has admitted its address
// (observed on k3s: "connection refused" one second after start), so the first dial is retried.
var migrateConnectWait = 60 * time.Second

// waitForDatabase dials until one connection succeeds or the wait ends. Only the dial is retried; the
// migration itself runs once.
func waitForDatabase(ctx context.Context, dsn string, wait time.Duration, log interface{ Warn(string, ...any) }) error {
	deadline := time.Now().Add(wait)
	delay := 500 * time.Millisecond
	for {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := pgx.Connect(attemptCtx, dsn)
		cancel()
		if err == nil {
			return conn.Close(ctx)
		}
		if time.Now().Add(delay).After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("database not reachable after %s: %w", wait, err)
		}
		log.Warn("database not reachable yet; retrying", "error", err.Error(), "retryIn", delay.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < 4*time.Second {
			delay *= 2
		}
	}
}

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
	if err := waitForDatabase(ctx, dsn, migrateConnectWait, log); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := store.MigrateWithSession(ctx, dsn, os.DirFS(dir), migrateSession); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	log.Info("migrations applied (no-op when the schema is current)", "dir", dir)
	return nil
}
