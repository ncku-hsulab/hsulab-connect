package sessionkeys

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Web terminal keys (PROTOCOL.md 12.8) are browser keys like session keys: bound to a sign-in, signed by a Passkey
// or a session key, never chain members. Their revocations go on the same device-key feed, so the relay cuts the
// browser stream and the target daemon closes it.

// feedTerminalRevocations feeds one device-key revocation per terminal key, each at the end of its owner's chain.
func feedTerminalRevocations(ctx context.Context, q *db.Queries, keys []db.TerminalKey) error {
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

// RevokeTerminalsSignedOut ends the terminal keys of every sign-in in directory_revoked_sessions.
func RevokeTerminalsSignedOut(ctx context.Context, q *db.Queries) (int, error) {
	keys, err := q.RevokeTerminalKeysOfRevokedSessions(ctx)
	if err != nil {
		return 0, err
	}
	return len(keys), feedTerminalRevocations(ctx, q, keys)
}

// RevokeTerminalsBySigner ends the terminal keys that one of signerKeyIDs (a Passkey or session key) signed.
func RevokeTerminalsBySigner(ctx context.Context, q *db.Queries, userID uuid.UUID, signerKeyIDs []string) error {
	if len(signerKeyIDs) == 0 {
		return nil
	}
	keys, err := q.RevokeTerminalKeysBySigner(ctx, db.RevokeTerminalKeysBySignerParams{UserID: userID, SignerKeyIds: signerKeyIDs})
	if err != nil {
		return err
	}
	return feedTerminalRevocations(ctx, q, keys)
}

// RevokeTerminalsOfUser ends every terminal key of a disabled or removed account.
func RevokeTerminalsOfUser(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	keys, err := q.RevokeTerminalKeysOfUser(ctx, userID)
	if err != nil {
		return err
	}
	return feedTerminalRevocations(ctx, q, keys)
}

// RevokeTerminal ends one of the person's own terminal keys (the tab closed). It reports false when the key was not
// live.
func RevokeTerminal(ctx context.Context, q *db.Queries, userID uuid.UUID, keyID string) (bool, error) {
	k, err := q.RevokeTerminalKey(ctx, db.RevokeTerminalKeyParams{UserID: userID, KeyID: keyID, Reason: pgtype.Text{String: "closed", Valid: true}})
	if err != nil {
		if store.IsNoRows(err) {
			return false, nil
		}
		return false, err
	}
	return true, feedTerminalRevocations(ctx, q, []db.TerminalKey{k})
}
