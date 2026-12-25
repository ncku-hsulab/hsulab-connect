// Package adminnotify is the one rule for a revoked administrator key: when a device key of a trusted administrator is
// revoked, every trusted administrator is told once (internal/adminset). Every path that revokes device keys calls
// KeysRevoked after the revocation, in the same transaction: the API revoke and reset, and the directory's automation
// revocation.
package adminnotify

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// KeysRevoked enqueues one connect.admin_key_revoked event per (revoked key, trusted administrator) when userID is a trusted
// administrator and keyIDs were just revoked. The event ID names the member, the key and the recipient, so a repeated call adds nothing
// (the outbox ignores a known ID).
func KeysRevoked(ctx context.Context, q *db.Queries, userID uuid.UUID, keyIDs []string) error {
	if len(keyIDs) == 0 {
		return nil
	}
	pins, err := adminset.Pins(ctx, q)
	if err != nil {
		return err
	}
	admins := make([]string, 0, len(pins))
	trusted := false
	for _, p := range pins {
		admins = append(admins, p.UserID)
		trusted = trusted || p.UserID == userID.String()
	}
	if !trusted {
		return nil
	}
	for _, keyID := range keyIDs {
		for _, admin := range admins {
			if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
				ID:        fmt.Sprintf("%s:%s:%s:%s", notifybridge.TopicAdminKeyRevoked, userID, keyID, admin),
				Topic:     notifybridge.TopicAdminKeyRevoked,
				Recipient: admin,
				Data:      map[string]any{"userId": userID.String(), "keyId": keyID},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
