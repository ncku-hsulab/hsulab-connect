package adminset_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestCacheFollowsInputsVersion: the administrator set is read once per inputs version, and any change to its inputs
// (here the admin flag) is seen at once.
func TestCacheFollowsInputsVersion(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	pool := st.Pool()
	admin := uuid.New()
	pub := bytes.Repeat([]byte{7}, 32)
	root := policy.KeyIDFor(pub)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq) VALUES ($1, 'PASSKEY', $2, 'root', 0)`, admin, pub)
	exec(`INSERT INTO directory_users (id, username, status, admin, passkey_key_ids) VALUES ($1, 'adm', 'ACTIVE', true, ARRAY[$2])`, admin, root)

	var c adminset.Cache
	q := st.Queries()
	set, err := c.Trusted(ctx, q)
	if err != nil || !set[admin] {
		t.Fatalf("admin not trusted: %v %v", set, err)
	}
	// A change outside the set's inputs moves no version, so the cached set answers without reading the keys.
	exec(`UPDATE user_device_keys SET label = 'renamed', public_key = $2 WHERE user_id = $1`, admin, bytes.Repeat([]byte{8}, 32))
	pins, err := c.Pins(ctx, q)
	if err != nil || len(pins) != 1 || pins[0].RootKeyID != root {
		t.Fatalf("cached pins %v %v, want the cached root", pins, err)
	}
	// The admin flag is an input: the next read sees it.
	exec(`UPDATE directory_users SET admin = false WHERE id = $1`, admin)
	set, err = c.Trusted(ctx, q)
	if err != nil || set[admin] {
		t.Fatalf("a removed admin is still trusted: %v %v", set, err)
	}
}
