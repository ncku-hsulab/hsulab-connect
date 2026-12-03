// Package sessionkeys revokes login-bound browser signing keys (PROTOCOL.md 12.3) and announces the revocations on
// the device-key revocation feed. The API (a person's own revocation, a Passkey leaving the chain) and the directory
// mirror (sign-out reaching Connect as directory_revoked_sessions) share it, so every path feeds the same item.
package sessionkeys

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Position is where on its owner's chain a revocation sits: the chain length and the canonical head at that length
// (PROTOCOL.md 12.1a). A session key never signs a chain link, so the position only orders the item like any other
// device-key revocation.
type Position struct {
	ChainSeq int
	HeadHash string
}

// PositionOf returns the position at the end of a live chain (rows in chain_seq order). An empty chain is position 0
// with an empty head.
func PositionOf(rows []db.UserDeviceKey) (Position, error) {
	n := len(rows)
	if n == 0 {
		return Position{}, nil
	}
	last := rows[n-1]
	if int(last.ChainSeq) != n-1 {
		return Position{}, fmt.Errorf("sessionkeys: device chain has a gap before position %d", n)
	}
	env, err := policy.DecodeEnvelope(last.LinkEnvelope)
	if err != nil {
		return Position{}, fmt.Errorf("sessionkeys: stored link %d: %w", n-1, err)
	}
	head, err := policy.LinkHeadHash(env)
	if err != nil {
		return Position{}, fmt.Errorf("sessionkeys: stored link %d: %w", n-1, err)
	}
	return Position{ChainSeq: n, HeadHash: head}, nil
}

// FeedRevocation appends the revocation of one session key at pos. It is the item a revoked chain key gets, so the
// relay and every daemon add the key to their revoked device keys without a new item kind.
func FeedRevocation(ctx context.Context, q *db.Queries, keyID string, pos Position) error {
	_, err := store.AppendFeed(ctx, q, "revocation", nil, map[string]any{
		"revocationKind": "device_key", "keyId": keyID,
		"revokedAtChainSeq": pos.ChainSeq, "revokedAtHeadHash": pos.HeadHash, "lost": false,
	})
	return err
}

// FeedRevocations feeds keys, each at the end of its owner's live chain.
func FeedRevocations(ctx context.Context, q *db.Queries, keys []db.SessionKey) error {
	positions := map[uuid.UUID]Position{}
	for _, k := range keys {
		pos, ok := positions[k.UserID]
		if !ok {
			rows, err := q.ListDeviceKeysForUser(ctx, k.UserID)
			if err != nil {
				return err
			}
			if pos, err = PositionOf(rows); err != nil {
				return err
			}
			positions[k.UserID] = pos
		}
		if err := FeedRevocation(ctx, q, k.KeyID, pos); err != nil {
			return err
		}
	}
	return nil
}

// RevokeSignedOut revokes every live session key whose sign-in is in directory_revoked_sessions and feeds the
// revocations. It runs in the caller's transaction, after the directory mirror is replaced.
func RevokeSignedOut(ctx context.Context, q *db.Queries) (int, error) {
	keys, err := q.RevokeSessionKeysOfRevokedSessions(ctx)
	if err != nil {
		return 0, err
	}
	if err := FeedRevocations(ctx, q, keys); err != nil {
		return 0, err
	}
	return len(keys), nil
}
