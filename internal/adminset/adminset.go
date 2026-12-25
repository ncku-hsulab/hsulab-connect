// Package adminset is the administrator set Connect trusts. Portal's signed directory snapshot marks an administrator
// (directory_users.admin, stored as admin AND ACTIVE). Automation accounts are never administrators. An administrator
// counts only when the chain root of the user is a Passkey that Portal lists: only then may the user sign an
// administrator-path revocation (protocol v0.14.0, VerifyKeyRevocation) or hold an AccessView admin entry. The root only
// names the chain, so it may be revoked (PROTOCOL.md 12.34, rule 4). Whoever accepts a signature checks its key.
package adminset

import (
	"context"
	"slices"
	"sync"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Trusted returns the trusted administrators, keyed by user ID.
func Trusted(ctx context.Context, q *db.Queries) (map[uuid.UUID]bool, error) {
	pins, err := Pins(ctx, q)
	if err != nil {
		return nil, err
	}
	return trustedOf(pins)
}

// trustedOf keys the administrators of pins by user ID.
func trustedOf(pins []policy.SignerChain) (map[uuid.UUID]bool, error) {
	out := make(map[uuid.UUID]bool, len(pins))
	for _, p := range pins {
		id, err := uuid.Parse(p.UserID)
		if err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, nil
}

// Pins returns the signer chains of the trusted administrators: each one's chain root, a Passkey listed in Portal's
// directory. These are the userPins of the administrator path of VerifyKeyRevocation.
func Pins(ctx context.Context, q *db.Queries) ([]policy.SignerChain, error) {
	users, err := q.ListAdminUsers(ctx)
	if err != nil {
		return nil, err
	}
	pins := make([]policy.SignerChain, 0, len(users))
	for _, u := range users {
		rows, err := q.ListDeviceKeysForUser(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		root, kind, ok := chainRoot(rows)
		if !ok || kind != "PASSKEY" || !slices.Contains(u.PasskeyKeyIds, root) {
			continue
		}
		pins = append(pins, policy.SignerChain{UserID: u.ID.String(), RootKeyID: root})
	}
	return pins, nil
}

// chainRoot returns the key ID and kind of the chain root in a user's rows.
func chainRoot(rows []db.UserDeviceKey) (keyID, kind string, ok bool) {
	for _, k := range rows {
		if k.ChainSeq == 0 {
			return policy.KeyIDFor(k.PublicKey), k.Kind, true
		}
	}
	return "", "", false
}

// Cache keeps the administrator set for one inputs version: the newest access_view hint (PROTOCOL.md 12.17), which
// every input of the set moves (directory_users admin, status and Passkeys; user_device_keys inserts, deletes and
// revocations). A request then costs one indexed query instead of one per administrator. The zero value is ready.
type Cache struct {
	mu      sync.Mutex
	valid   bool
	version int64
	pins    []policy.SignerChain
}

// Pins is Pins for the current inputs version.
func (c *Cache) Pins(ctx context.Context, q *db.Queries) ([]policy.SignerChain, error) {
	version, err := q.AccessViewInputsVersion(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.valid && c.version == version {
		pins := slices.Clone(c.pins)
		c.mu.Unlock()
		return pins, nil
	}
	c.mu.Unlock()
	// The set is read after the version, so it is at least as new as the version it is stored under.
	pins, err := Pins(ctx, q)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if !c.valid || version >= c.version {
		c.valid, c.version, c.pins = true, version, slices.Clone(pins)
	}
	c.mu.Unlock()
	return pins, nil
}

// Trusted is Trusted for the current inputs version.
func (c *Cache) Trusted(ctx context.Context, q *db.Queries) (map[uuid.UUID]bool, error) {
	pins, err := c.Pins(ctx, q)
	if err != nil {
		return nil, err
	}
	return trustedOf(pins)
}
