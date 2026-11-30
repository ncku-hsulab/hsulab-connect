package api

import (
	"context"
	"fmt"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// chainOf rebuilds a user's device chain from its stored link list (PROTOCOL.md 12.2, chain
// positions). The list is the stored link envelopes in chain_seq order. Every row must sit at its
// own index and every link must verify when it is replayed from the root, so the next chainSeq is
// the length of the list that verifies, not a count of rows. A gap or a stored link that fails to
// replay is a server fault, not a client error.
//
// Revoked keys stay in the replay because they signed the earlier links, but they are removed from
// the signers: a revoked key cannot sign anything new. MACHINE keys are recorded by the replay and
// never become signers.
func (s *Server) chainOf(ctx context.Context, rows []db.UserDeviceKey, userID string) (policy.DeviceChain, error) {
	_ = ctx
	chain := policy.NewDeviceChain(userID)
	revoked := map[string]bool{}
	for i, row := range rows {
		if int(row.ChainSeq) != i {
			return policy.DeviceChain{}, internalErr(fmt.Errorf("device chain of %s has a gap at position %d", userID, i))
		}
		env, err := policy.DecodeEnvelope(row.LinkEnvelope)
		if err != nil {
			return policy.DeviceChain{}, internalErr(fmt.Errorf("stored link %d: %w", i, err))
		}
		_, next, err := chain.AcceptLink(env, s.policyVerifier())
		if err != nil {
			return policy.DeviceChain{}, internalErr(fmt.Errorf("stored link %d does not replay: %w", i, err))
		}
		chain = next
		if row.RevokedAt.Valid {
			revoked[policy.KeyIDFor(row.PublicKey)] = true
		}
	}
	chain.Keys = slices.DeleteFunc(slices.Clone(chain.Keys), func(k policy.PinnedKey) bool { return revoked[k.ID] })
	return chain, nil
}
