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
	return tx.Commit(ctx)
}

// Migrate applies all pending goose migrations from dir (db/migrations in this repository).
func Migrate(ctx context.Context, dsn string, dir fs.FS) error {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("store: open migration connection: %w", err)
	}
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, dir)
	if err != nil {
		return fmt.Errorf("store: goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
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
