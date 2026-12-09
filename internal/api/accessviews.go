package api

import (
	"context"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// refreshAccessViews recomputes the AccessView of every user who owns or holds a grant on the
// machine. It runs in the same transaction as the change, so the feed never shows a stale view
// for a committed change.
func (s *Server) refreshAccessViews(ctx context.Context, q *db.Queries, machineID uuid.UUID) error {
	admins, err := s.trustedAdmins(ctx, q)
	if err != nil {
		return err
	}
	owners, err := accessview.OwnersOfMachine(ctx, q, admins, machineID)
	if err != nil {
		return internalErr(err)
	}
	if err := accessview.Recompute(ctx, q, admins, owners); err != nil {
		return internalErr(err)
	}
	return nil
}

// trustedAdmins is the administrator set that trust decisions and AccessView admin entries use (internal/adminset).
func (s *Server) trustedAdmins(ctx context.Context, q *db.Queries) (accessview.AdminSet, error) {
	admins, err := adminset.Trusted(ctx, q)
	if err != nil {
		return nil, internalErr(err)
	}
	return admins, nil
}

// trustedPins is the Passkey chain pins of the trusted administrators (internal/adminset).
func (s *Server) trustedPins(ctx context.Context, q *db.Queries) ([]policy.SignerChain, error) {
	pins, err := adminset.Pins(ctx, q)
	if err != nil {
		return nil, internalErr(err)
	}
	return pins, nil
}
