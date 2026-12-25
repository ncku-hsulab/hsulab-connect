package sessionkeys

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Web terminal keys (PROTOCOL.md 12.8) are browser keys like session keys: bound to a sign-in, signed by a Passkey
// or a session key, never chain members. Their revocations go on the same device-key feed, so the relay cuts the
// browser stream and the target daemon closes it.

// feedTerminalRevocations feeds one device-key revocation per terminal key, each at the end of its owner's chain. The
// item carries the reason, so the relay can say why a browser stream was cut (rights_reduced cuts as "reduced").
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
		c := accesschange.Change{
			Kind: accesschange.KindSessionKey, UserID: k.UserID, KeyID: k.KeyID, ChainSeq: int32(pos.ChainSeq), HeadHash: pos.HeadHash, //nolint:gosec // chain lengths are small
		}
		if k.RevokeReason.Valid {
			c.Reason = k.RevokeReason.String
		}
		if _, err := accesschange.Record(ctx, q, c); err != nil {
			return err
		}
	}
	return nil
}

// RevokeTerminalsForRights ends the live terminal keys of userID because its SSH rights shrank: every key when
// machineID is nil (a demotion from administrator), otherwise the keys for that machine (a revoked SSH grant). It
// feeds the revocations and audits the event (terminal_key.revoked, reason rights_reduced). It returns how many keys
// ended; zero writes no audit event.
func RevokeTerminalsForRights(ctx context.Context, q *db.Queries, userID uuid.UUID, machineID *uuid.UUID) (int, error) {
	var keys []db.TerminalKey
	var err error
	detail := map[string]any{"reason": "rights_reduced"}
	if machineID == nil {
		keys, err = q.RevokeTerminalKeysOfUserRights(ctx, userID)
	} else {
		keys, err = q.RevokeTerminalKeysOfMachineRights(ctx, db.RevokeTerminalKeysOfMachineRightsParams{UserID: userID, MachineID: *machineID})
		detail["machineId"] = machineID.String()
	}
	if err != nil {
		return 0, err
	}
	if len(keys) == 0 {
		return 0, nil
	}
	if err := feedTerminalRevocations(ctx, q, keys); err != nil {
		return 0, err
	}
	detail["count"] = len(keys)
	raw, err := json.Marshal(detail)
	if err != nil {
		return 0, err
	}
	if err := q.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		Action: "terminal_key.revoked", Subject: pgtype.Text{String: userID.String(), Valid: true}, Detail: raw,
	}); err != nil {
		return 0, err
	}
	return len(keys), nil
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
