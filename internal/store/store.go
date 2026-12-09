// Package store opens the connect database, runs goose migrations and provides the transaction
// and feed helpers shared by the API and the background workers. SQL lives in db/queries and is
// compiled by sqlc into internal/store/db.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver for goose
	"github.com/pressly/goose/v3"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// MaxPoolConns is the ceiling the connect database role allows (CONNECTION LIMIT 20, design section 7).
const MaxPoolConns = 18

// StatementTimeout bounds every statement so Connect cannot starve Portal's database.
const StatementTimeout = "5000"

// Store is the connection pool plus the typed query set.
type Store struct {
	pool *pgxpool.Pool

	// wakeMu guards wake and topics. wake is closed after each committed transaction made through InTx, so
	// that the feed stream of this process wakes at once instead of waiting for its poll. topics are closed by
	// notifications on WakeChannel (wake.go), which reach every replica.
	wakeMu    sync.Mutex
	wake      chan struct{}
	topics    map[string]chan struct{}
	listening atomic.Bool
}

// Changed returns a channel that is closed when the next transaction of this process commits. A
// reader takes the channel before it reads, then waits on it, so no commit is missed.
func (s *Store) Changed() <-chan struct{} {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.wake == nil {
		s.wake = make(chan struct{})
	}
	return s.wake
}

// signalCommit wakes everyone waiting on Changed.
func (s *Store) signalCommit() {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
}

// Open connects to the database. maxConns must be between 1 and MaxPoolConns.
func Open(ctx context.Context, dsn string, maxConns int32) (*Store, error) {
	if maxConns < 1 || maxConns > MaxPoolConns {
		return nil, fmt.Errorf("store: max connections %d outside 1..%d", maxConns, MaxPoolConns)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: parse database URL: %w", err)
	}
	cfg.MaxConns = maxConns
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = StatementTimeout
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the pool for the directory leader lock and the health check.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Queries returns the query set bound to the pool (no transaction).
func (s *Store) Queries() *db.Queries { return db.New(s.pool) }

// InTx runs fn in one transaction. The error returned by fn rolls the transaction back.
func (s *Store) InTx(ctx context.Context, fn func(q *db.Queries) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(db.New(tx)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.signalCommit()
	return nil
}

// Migrate applies all pending goose migrations from dir (db/migrations in this repository).
func Migrate(ctx context.Context, dsn string, dir fs.FS) error {
	return MigrateWithSession(ctx, dsn, dir, nil)
}

// MigrateWithSession is Migrate with session parameters set on every connection of the migration pool
// (for example statement_timeout and lock_timeout, see the migrate subcommand). They travel in the
// connection string, so they apply from the first statement, and goose's own tables are unaffected.
func MigrateWithSession(ctx context.Context, dsn string, dir fs.FS, params map[string]string) error {
	dsn, err := withRuntimeParams(dsn, params)
	if err != nil {
		return fmt.Errorf("store: migration connection string: %w", err)
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("store: open migration connection: %w", err)
	}
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, dir, goose.WithGoMigrations(goMigrations()...))
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

// MigrateUpTo applies the pending migrations up to and including version. Tests use it to seed a schema of an earlier
// version and then check what a later migration does to the rows.
func MigrateUpTo(ctx context.Context, dsn string, dir fs.FS, version int64) error {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("store: open migration connection: %w", err)
	}
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, dir, goose.WithGoMigrations(goMigrations()...))
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	if _, err := provider.UpTo(ctx, version); err != nil {
		return fmt.Errorf("store: migrate to %d: %w", version, err)
	}
	return nil
}

// AppendFeed writes one item to the global internal feed (PROTOCOL.md section 7) and returns its seq.
// The payload must contain public or signed material only.
func AppendFeed(ctx context.Context, q *db.Queries, kind string, machineID *uuid.UUID, payload map[string]any) (int64, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("store: encode feed payload: %w", err)
	}
	arg := db.InsertFeedItemParams{Kind: kind, Payload: raw}
	if machineID != nil {
		arg.MachineID = uuid.NullUUID{UUID: *machineID, Valid: true}
	}
	return q.InsertFeedItem(ctx, arg)
}

// IsNoRows reports whether err is pgx's no-rows error.
func IsNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// withRuntimeParams adds session parameters to a postgres:// URL. The keys are sorted by the URL encoder, so
// the same input always yields the same string. An empty map returns dsn unchanged.
func withRuntimeParams(dsn string, params map[string]string) (string, error) {
	if len(params) == 0 {
		return dsn, nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", errors.New("only postgres:// URLs take session parameters")
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
