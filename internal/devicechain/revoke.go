// Package devicechain revokes chain keys on the server and announces the revocations (PROTOCOL.md 12.1, Q15). The
// API (one key, a chain reset) and the directory mirror (an automation account that leaves ACTIVE, D2) share it, so
// every path writes the same feed items and ends the same grants.
package devicechain

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// RevokeOptions are the choices of a revocation (PROTOCOL.md 12.1, Q15 follow-ups).
type RevokeOptions struct {
	// Lost is recorded on the audit and feed items. It changes no access by itself.
	Lost bool `json:"lost"`
	// AlsoRemoveApproved revokes the devices this key approved, transitively.
	AlsoRemoveApproved bool `json:"alsoRemoveApproved"`
	// AlsoRevokeGrants revokes the still-valid grants that these keys introduced into policies.
	AlsoRevokeGrants bool `json:"alsoRevokeGrants"`
	// Carry is the key ID that roots the next generation (a reset with a key of this chain). Its row is closed
	// without a revocation: no feed item, no ended grants or browser keys, so daemons keep trusting it.
	Carry string `json:"-"`
	// Documents maps each revoked key ID to its canonical signed hsulab.key-revocation/1 envelope. The API checks them
	// against Plan before it calls RevokeKey.
	Documents map[string][]byte `json:"-"`
	// UnsignedReason is the reason a system revocation has no document (directory, reset). A revocation of a key with no
	// document and no reason is refused.
	UnsignedReason string `json:"-"`
	// Admins is the trusted administrator set (adminroster.Trust.TrustedAdmins) that the AccessView recomputes use. The
	// caller sets it; a nil set computes no administrator entries.
	Admins accessview.AdminSet `json:"-"`
}

// Plan returns the keys that revoking key with opts revokes (the key, and with AlsoRemoveApproved the devices it
// approved, transitively), and the chain position they are revoked at: the chain length and the head at that length.
// The revocation's documents must name exactly these keys at exactly this position.
func Plan(rows []db.UserDeviceKey, key db.UserDeviceKey, opts RevokeOptions) ([]db.UserDeviceKey, uint64, string, error) {
	seq := len(rows)
	head, err := HeadAtChainSeq(rows, int32(seq)) //nolint:gosec // chain lengths are small
	if err != nil {
		return nil, 0, "", err
	}
	keys := []db.UserDeviceKey{key}
	if opts.AlsoRemoveApproved {
		for i := 0; i < len(keys); i++ {
			keys = append(keys, ApprovedBy(rows, keys[i].ID)...)
		}
	}
	return keys, uint64(seq), head, nil
}

// RevokeChain revokes every live key of the user's live chain, MACHINE links included, with options applied to each.
// It locks the chain for the rest of q's transaction and returns the chain rows as read before the revocation and the
// number of keys it revoked. A chain with no live key is left alone, so repeating it is a no-op.
func RevokeChain(ctx context.Context, q *db.Queries, actor, userID uuid.UUID, opts RevokeOptions) ([]db.UserDeviceKey, int, error) {
	if err := q.LockDeviceChain(ctx, userID.String()); err != nil {
		return nil, 0, err
	}
	rows, err := q.ListDeviceKeysForUser(ctx, userID)
	if err != nil {
		return nil, 0, err
	}
	n := 0
	for _, k := range rows {
		if k.RevokedAt.Valid {
			continue
		}
		if opts.Carry != "" && policy.KeyIDFor(k.PublicKey) == opts.Carry {
			if _, err := q.CarryDeviceKey(ctx, db.CarryDeviceKeyParams{
				ID: k.ID, UserID: k.UserID, RevokedAtChainSeq: pgtype.Int4{Int32: int32(len(rows)), Valid: true}, //nolint:gosec // chain lengths are small
			}); err != nil {
				return nil, 0, err
			}
			continue
		}
		ids, _, err := RevokeKey(ctx, q, actor, k, rows, opts)
		if err != nil {
			return nil, 0, err
		}
		n += len(ids)
	}
	// The chain's rights end with it, so the user's browser terminal keys end too (PROTOCOL.md 12.8, reason
	// rights_reduced). This runs even when no device key was revoked: a live terminal key is a right of its own.
	if _, err := sessionkeys.RevokeTerminalsForRights(ctx, q, userID, nil); err != nil {
		return nil, 0, err
	}
	return rows, n, nil
}

// RevokeKey revokes one chain key, its bound grants, and (per options) the devices it approved and the grants it
// introduced. rows is the user's chain as read in the same transaction. It returns the revoked device-key row IDs and
// the number of grants it ended.
func RevokeKey(ctx context.Context, q *db.Queries, actor uuid.UUID, key db.UserDeviceKey, rows []db.UserDeviceKey, opts RevokeOptions) ([]string, int, error) {
	seq := len(rows)
	keyID := policy.KeyIDFor(key.PublicKey)
	// The revocation is documented by its signed envelope, or it names why it has none (protocol v0.9).
	envelope, signed := opts.Documents[keyID]
	if !signed && opts.UnsignedReason == "" {
		return nil, 0, fmt.Errorf("revocation of %s has neither a signed document nor a reason", keyID)
	}
	// A roster version and a revocation are serialized, so the roster position recorded here is the version the
	// verifier sees at this revocation (PROTOCOL.md 3.5.6, positional revocation).
	if err := q.LockAdminRoster(ctx); err != nil {
		return nil, 0, err
	}
	params := db.RevokeDeviceKeyParams{
		ID: key.ID, UserID: key.UserID, RevokedAtChainSeq: pgtype.Int4{Int32: int32(seq), Valid: true}, //nolint:gosec // chain lengths are small
	}
	if signed {
		params.RevocationEnvelope = envelope
	} else {
		params.RevocationUnsignedReason = pgtype.Text{String: opts.UnsignedReason, Valid: true}
	}
	if _, err := q.RevokeDeviceKey(ctx, params); err != nil {
		return nil, 0, err
	}
	head, err := HeadAtChainSeq(rows, int32(seq)) //nolint:gosec // chain lengths are small
	if err != nil {
		return nil, 0, err
	}
	feedPayload := map[string]any{
		"revocationKind": "device_key", "keyId": keyID, "revokedAtChainSeq": seq, "revokedAtHeadHash": head, "lost": opts.Lost,
	}
	if signed {
		// The signed document rides with the revocation to relays and daemons (Revocation.key_revocation).
		feedPayload["keyRevocation"] = json.RawMessage(envelope)
	}
	// Q15: the key is inactive everywhere, so it goes on the global feed once. The head is the canonical chain
	// head at revokedAtChainSeq, so a relay or daemon can refuse links by the key that sit on a fork (PROTOCOL.md 12.1a).
	if _, err := store.AppendFeed(ctx, q, "revocation", nil, feedPayload); err != nil {
		return nil, 0, err
	}
	if _, err := store.AppendFeed(ctx, q, "user_chain", nil, map[string]any{
		"userId": key.UserID.String(), "deviceKeyId": key.ID.String(), "keyId": keyID, "revoked": true,
	}); err != nil {
		return nil, 0, err
	}
	// A Passkey that leaves the chain takes the browser keys it delegated with it, at the same position.
	if key.Kind == "PASSKEY" {
		if err := revokeSessionKeysOfPasskey(ctx, q, key.UserID, keyID, sessionkeys.Position{ChainSeq: seq, HeadHash: head}); err != nil {
			return nil, 0, err
		}
	}
	ids := []string{key.ID.String()}
	grantCount := 0
	// Grants bound to the device are always revoked with it.
	bound, err := q.RevokeGrantsByDeviceKey(ctx, db.RevokeGrantsByDeviceKeyParams{
		DeviceKeyID: uuid.NullUUID{UUID: key.ID, Valid: true}, RevokedByID: uuid.NullUUID{UUID: actor, Valid: true},
	})
	if err != nil {
		return nil, 0, err
	}
	grantCount += len(bound)
	for _, g := range bound {
		if err := feedGrantRevocation(ctx, q, opts.Admins, g.MachineID, g.ID); err != nil {
			return nil, 0, err
		}
	}
	if opts.AlsoRevokeGrants {
		introduced, err := q.ListActiveGrantsIntroducedBy(ctx, pgtype.Text{String: keyID, Valid: true})
		if err != nil {
			return nil, 0, err
		}
		for _, g := range introduced {
			if _, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: g.ID, MachineID: g.MachineID, RevokedByID: uuid.NullUUID{UUID: actor, Valid: true}}); err != nil {
				if store.IsNoRows(err) {
					continue
				}
				return nil, 0, err
			}
			grantCount++
			if err := feedGrantRevocation(ctx, q, opts.Admins, g.MachineID, g.ID); err != nil {
				return nil, 0, err
			}
		}
	}
	if opts.AlsoRemoveApproved {
		for _, child := range ApprovedBy(rows, key.ID) {
			sub, n, err := RevokeKey(ctx, q, actor, child, rows, opts)
			if err != nil {
				return nil, 0, err
			}
			ids = append(ids, sub...)
			grantCount += n
		}
	}
	return ids, grantCount, nil
}

// ApprovedBy returns the active keys that were signed directly by keyID.
func ApprovedBy(rows []db.UserDeviceKey, keyID uuid.UUID) []db.UserDeviceKey {
	var out []db.UserDeviceKey
	for _, k := range rows {
		if !k.RevokedAt.Valid && k.SignedByID.Valid && k.SignedByID.UUID == keyID {
			out = append(out, k)
		}
	}
	return out
}

// HeadAtChainSeq returns the canonical chain head at chain length n: the hash of the stored link at n-1.
// The stored links are append-only and replay from the root, so the head is fixed by the rows.
func HeadAtChainSeq(rows []db.UserDeviceKey, n int32) (string, error) {
	for _, r := range rows {
		if r.ChainSeq == n-1 {
			env, err := policy.DecodeEnvelope(r.LinkEnvelope)
			if err != nil {
				return "", err
			}
			return policy.LinkHeadHash(env)
		}
	}
	return "", fmt.Errorf("device chain has no link at position %d", n-1)
}

// revokeSessionKeysOfPasskey revokes the session keys a chain Passkey delegated, at the Passkey's own revocation
// position.
func revokeSessionKeysOfPasskey(ctx context.Context, q *db.Queries, userID uuid.UUID, passkeyKeyID string, pos sessionkeys.Position) error {
	keys, err := q.RevokeSessionKeysByPasskey(ctx, db.RevokeSessionKeysByPasskeyParams{UserID: userID, PasskeyKeyID: passkeyKeyID})
	if err != nil {
		return err
	}
	signers := []string{passkeyKeyID}
	for _, k := range keys {
		if err := sessionkeys.FeedRevocation(ctx, q, k.KeyID, pos); err != nil {
			return err
		}
		signers = append(signers, k.KeyID)
	}
	// Terminal keys the Passkey or one of its session keys signed end with them (PROTOCOL.md 12.8).
	return sessionkeys.RevokeTerminalsBySigner(ctx, q, userID, signers)
}

// feedGrantRevocation announces one revoked grant to its machine and recomputes the AccessView of every user who owns
// or holds a grant on it, in the same transaction.
func feedGrantRevocation(ctx context.Context, q *db.Queries, admins accessview.AdminSet, machineID, grantID uuid.UUID) error {
	mid := machineID
	if _, err := store.AppendFeed(ctx, q, "revocation", &mid, map[string]any{"revocationKind": "grant", "grantId": grantID.String()}); err != nil {
		return err
	}
	owners, err := accessview.OwnersOfMachine(ctx, q, admins, machineID)
	if err != nil {
		return err
	}
	return accessview.Recompute(ctx, q, admins, owners)
}

// RevokedKeyIDs returns the key IDs a RevokeChain call revoked, given the rows it returned: the live keys, except the
// carried key (closed without a revocation, see RevokeOptions.Carry).
func RevokedKeyIDs(rows []db.UserDeviceKey, carry string) []string {
	var ids []string
	for _, k := range rows {
		id := policy.KeyIDFor(k.PublicKey)
		if k.RevokedAt.Valid || id == carry {
			continue
		}
		ids = append(ids, id)
	}
	return ids
}
