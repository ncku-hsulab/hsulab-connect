// Package adminnotify is the one rule for a revoked administrator key: when a device key of a current or past administrator
// is revoked, every administrator of the current verified roster is told once, unless the roster already lists the key.
// Every path that revokes device keys calls KeysRevoked after the revocation, in the same transaction: the API revoke and
// reset, and the directory's automation revocation.
package adminnotify

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// KeysRevoked enqueues one connect.admin_key_revoked event per (revoked key, current roster administrator) when userID
// has been an administrator and keyIDs were just revoked and are not in the current roster's revokedSigners. The event ID
// names the key and the recipient, so a repeated call adds nothing (the outbox ignores a known ID).
func KeysRevoked(ctx context.Context, q *db.Queries, userID uuid.UUID, keyIDs []string) error {
	if len(keyIDs) == 0 {
		return nil
	}
	history, err := adminroster.AdminHistory(ctx, q)
	if err != nil {
		return err
	}
	if !history[userID.String()] {
		return nil
	}
	latest, err := q.GetLatestAdminRosterVersion(ctx)
	if store.IsNoRows(err) {
		// No roster version: no current administrator to tell.
		return nil
	}
	if err != nil {
		return err
	}
	env, err := policy.DecodeEnvelope(latest.Envelope)
	if err != nil {
		return err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return err
	}
	var roster policy.AdminRoster
	if err := json.Unmarshal(payload, &roster); err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, r := range roster.RevokedSigners {
		listed[r.UserID+"/"+r.KeyID] = true
	}
	for _, keyID := range keyIDs {
		if listed[userID.String()+"/"+keyID] {
			continue
		}
		for _, a := range roster.Admins {
			if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
				ID:        fmt.Sprintf("%s:%s:%s", notifybridge.TopicAdminKeyRevoked, keyID, a.UserID),
				Topic:     notifybridge.TopicAdminKeyRevoked,
				Recipient: a.UserID,
				Data:      map[string]any{"userId": userID.String(), "keyId": keyID},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
