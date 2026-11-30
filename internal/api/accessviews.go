package api

import (
	"context"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// refreshAccessViews recomputes the AccessView of every user who owns or holds a grant on the
// machine. It runs in the same transaction as the change, so the feed never shows a stale view
// for a committed change.
func (s *Server) refreshAccessViews(ctx context.Context, q *db.Queries, machineID uuid.UUID) error {
	owners, err := accessview.OwnersOfMachine(ctx, q, machineID)
	if err != nil {
		return internalErr(err)
	}
	if err := accessview.Recompute(ctx, q, owners); err != nil {
		return internalErr(err)
	}
	return nil
}
