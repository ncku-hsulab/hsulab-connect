// Package storetest provides a clean, migrated database for integration tests. Tests that need it
// are skipped unless CONNECT_TEST_DATABASE_URL points at a disposable PostgreSQL database; the
// schema of that database is dropped and rebuilt for every call.
package storetest

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// EnvVar names the disposable test database.
const EnvVar = "CONNECT_TEST_DATABASE_URL"

// Open returns a migrated store, or skips the test when no test database is configured.
func Open(t *testing.T) *store.Store {
	t.Helper()
	st, finish := OpenAt(t, 0)
	finish()
	return st
}

// OpenAt returns a store migrated up to version (0 means none) and a function that applies the remaining migrations.
// Migration tests seed rows of the older schema between the two.
func OpenAt(t *testing.T, version int64) (*store.Store, func()) {
	t.Helper()
	dsn := os.Getenv(EnvVar)
	if dsn == "" {
		t.Skipf("%s is not set; database integration tests were not executed", EnvVar)
	}
	ctx := context.Background()
	// Each test gets its own schema, so packages and tests can run in parallel on one server.
	schema := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	admin, err := store.Open(ctx, dsn, 1)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if _, err := admin.Pool().Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Pool().Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		admin.Close()
	})
	scoped := dsn + "&search_path=" + schema
	if !strings.Contains(dsn, "?") {
		scoped = dsn + "?search_path=" + schema
	}
	st, err := store.Open(ctx, scoped, 4)
	if err != nil {
		t.Fatalf("open scoped database: %v", err)
	}
	t.Cleanup(st.Close)
	if version > 0 {
		if err := store.MigrateUpTo(ctx, scoped, os.DirFS(MigrationsDir()), version); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	return st, func() {
		t.Helper()
		if err := store.Migrate(ctx, scoped, os.DirFS(MigrationsDir())); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
}

// MigrationsDir is the repository's db/migrations directory, found relative to this file.
func MigrationsDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "db", "migrations")
}
