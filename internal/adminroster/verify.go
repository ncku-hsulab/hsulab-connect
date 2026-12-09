package adminroster

import (
	"context"
	"fmt"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// CheckStored replays the stored roster chain from the pinned genesis hash with the protocol verifier. It returns the
// number of stored versions. An empty pin means no genesis is fixed yet, so there is nothing to check. Startup logs an
// error when this fails: the stored chain then no longer matches what hsulabd and Portal were given.
func CheckStored(ctx context.Context, q *db.Queries, v policy.Verifier, pin string, now time.Time) (int, error) {
	if pin == "" {
		return 0, nil
	}
	rows, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		return 0, err
	}
	envs := make([]policy.Envelope, 0, len(rows))
	for _, row := range rows {
		env, err := policy.DecodeEnvelope(row.Envelope)
		if err != nil {
			return 0, fmt.Errorf("stored version %d: %w", row.Version, err)
		}
		envs = append(envs, env)
	}
	if len(envs) == 0 {
		return 0, nil
	}
	rev, err := LoadRevocations(ctx, q)
	if err != nil {
		return 0, err
	}
	if _, err := v.VerifyRosterChain(pin, envs, rev.ChainRevoked, rev.RosterRevokedAt, now); err != nil {
		return len(envs), fmt.Errorf("stored roster does not verify against the pinned genesis: %w", err)
	}
	return len(envs), nil
}
