package devicechain

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// RevokedKey is one revoked device or Passkey key of a chain, read from Connect's rows. Positions and envelopes are never
// taken from a client.
type RevokedKey struct {
	UserID uuid.UUID
	KeyID  string
	// ChainSeq and HeadHash are the chain position of the revocation (the length, and the head at that length).
	ChainSeq uint64
	HeadHash string
	// Envelope is the canonical hsulab.key-revocation/1 envelope. Nil when the revocation is unsigned.
	Envelope []byte
	// Unsigned is the reason an unsigned revocation has no envelope (legacy, directory, reset, carried, superseded). Empty
	// when signed.
	Unsigned string
}

// LoadRevokedKeys returns every revoked key of every chain (carried-over rows are not revocations), in user and chain order.
// A revocation's position is a position of its own chain generation: after a chain reset the old generation's rows stay
// in the table, so the head is read from the rows of the revoked key's generation, never from the newest one.
func LoadRevokedKeys(ctx context.Context, q *db.Queries) ([]RevokedKey, error) {
	rows, err := q.ListRevokedDeviceKeys(ctx)
	if err != nil {
		return nil, err
	}
	type chainKey struct {
		user       uuid.UUID
		generation int32
	}
	chains := map[chainKey][]db.UserDeviceKey{}
	out := make([]RevokedKey, 0, len(rows))
	for _, k := range rows {
		ck := chainKey{user: k.UserID, generation: k.ChainGeneration}
		chain, ok := chains[ck]
		if !ok {
			all, err := q.ListDeviceKeysForUserAllGenerations(ctx, k.UserID)
			if err != nil {
				return nil, err
			}
			for _, r := range all {
				if r.ChainGeneration == k.ChainGeneration {
					chain = append(chain, r)
				}
			}
			chains[ck] = chain
		}
		seq := k.RevokedAtChainSeq.Int32
		head, err := HeadAtChainSeq(chain, seq)
		if err != nil {
			return nil, err
		}
		if !hasRoot(chain) {
			return nil, errors.New("a revoked key's generation has no root")
		}
		out = append(out, RevokedKey{
			UserID: k.UserID, KeyID: policy.KeyIDFor(k.PublicKey), ChainSeq: uint64(seq), //nolint:gosec // chain positions are small counters
			HeadHash: head, Envelope: k.RevocationEnvelope, Unsigned: k.RevocationUnsignedReason.String,
		})
	}
	return out, nil
}

// hasRoot reports whether the rows have a chain root (chain position 0).
func hasRoot(rows []db.UserDeviceKey) bool {
	for _, k := range rows {
		if k.ChainSeq == 0 {
			return true
		}
	}
	return false
}
