package api

import (
	"context"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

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
