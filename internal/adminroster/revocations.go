package adminroster

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// RevocationSet is the device-key revocation state that the roster verifier needs (PROTOCOL.md 3.5.6). Carried-over
// rows are not revocations and are left out.
type RevocationSet struct {
	// RosterRevokedAt maps a revoked key ID to the roster version current when it was revoked (0 = before any roster).
	RosterRevokedAt map[string]uint64
	// ChainRevoked maps a revoked key ID to its position in its user's chain (length and head at that length).
	ChainRevoked map[string]policy.RevokedKey
}

// ChainRevocation is one chainRevoked entry of the Portal body and of GET /api/v1/admin-roster.
type ChainRevocation struct {
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
	RevokedAtHeadHash string `json:"revokedAtHeadHash"`
}

// RosterRevocation is one revoked entry of GET /api/v1/admin-roster.
type RosterRevocation struct {
	KeyID         string `json:"keyId"`
	RosterVersion uint64 `json:"rosterVersion"`
}

// LoadRevocations reads every revoked device key with its positions.
func LoadRevocations(ctx context.Context, q *db.Queries) (RevocationSet, error) {
	out := RevocationSet{RosterRevokedAt: map[string]uint64{}, ChainRevoked: map[string]policy.RevokedKey{}}
	rows, err := q.ListRevokedDeviceKeys(ctx)
	if err != nil {
		return out, err
	}
	chains := map[uuid.UUID][]db.UserDeviceKey{}
	for _, k := range rows {
		chain, ok := chains[k.UserID]
		if !ok {
			chain, err = q.ListDeviceKeysForUser(ctx, k.UserID)
			if err != nil {
				return out, err
			}
			chains[k.UserID] = chain
		}
		seq := k.RevokedAtChainSeq.Int32
		head, err := devicechain.HeadAtChainSeq(chain, seq)
		if err != nil {
			return out, err
		}
		keyID := policy.KeyIDFor(k.PublicKey)
		out.ChainRevoked[keyID] = policy.RevokedKey{ChainSeq: uint64(seq), HeadHash: head} //nolint:gosec // chain positions are small counters
		out.RosterRevokedAt[keyID] = uint64(k.RevokedAtRosterVersion)                      //nolint:gosec // roster versions are small counters
	}
	return out, nil
}

// RosterList returns the roster-positioned revocations sorted by key ID.
func (r RevocationSet) RosterList() []RosterRevocation {
	out := make([]RosterRevocation, 0, len(r.RosterRevokedAt))
	for id, v := range r.RosterRevokedAt {
		out = append(out, RosterRevocation{KeyID: id, RosterVersion: v})
	}
	slices.SortFunc(out, func(a, b RosterRevocation) int { return strings.Compare(a.KeyID, b.KeyID) })
	return out
}

// ChainList returns the chain-positioned revocations sorted by key ID.
func (r RevocationSet) ChainList() []ChainRevocation {
	out := make([]ChainRevocation, 0, len(r.ChainRevoked))
	for id, c := range r.ChainRevoked {
		out = append(out, ChainRevocation{KeyID: id, RevokedAtChainSeq: c.ChainSeq, RevokedAtHeadHash: c.HeadHash})
	}
	slices.SortFunc(out, func(a, b ChainRevocation) int { return strings.Compare(a.KeyID, b.KeyID) })
	return out
}
