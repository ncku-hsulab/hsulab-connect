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

// A revoked root still names its administrator's chain, for as long as Portal lists it (PROTOCOL.md 12.35, rules 4 and 5).
func TestRevokedRootStaysAdministrator(t *testing.T) {
	st := storetest.Open(t)
	admin, pub := uuid.New(), bytes.Repeat([]byte{7}, 32)
	root := policy.KeyIDFor(pub)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, revoked_at, revoked_at_chain_seq) VALUES ($1, 'PASSKEY', $2, 'root', 0, now(), 1)`, []any{admin, pub}},
		{`INSERT INTO directory_users (id, username, status, admin, passkey_key_ids) VALUES ($1, 'adm', 'ACTIVE', true, ARRAY[$2])`, []any{admin, root}},
	} {
		if _, err := st.Pool().Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	pins, err := adminset.Pins(t.Context(), st.Queries())
	if err != nil || len(pins) != 1 || pins[0].RootKeyID != root {
		t.Fatalf("pins %v %v, want the revoked root", pins, err)
	}
	// A chain that an earlier release rooted in a computer gives no administrator, even when Portal lists its key.
	if _, err := st.Pool().Exec(t.Context(), `UPDATE user_device_keys SET kind = 'CLI'`); err != nil {
		t.Fatal(err)
	}
	if pins, err = adminset.Pins(t.Context(), st.Queries()); err != nil || len(pins) != 0 {
		t.Fatalf("pins %v %v, want none for a root that is not a Passkey", pins, err)
	}
	if _, err := st.Pool().Exec(t.Context(), `UPDATE user_device_keys SET kind = 'PASSKEY'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(t.Context(), `UPDATE directory_users SET passkey_key_ids = '{}'`); err != nil {
		t.Fatal(err)
	}
	if pins, err = adminset.Pins(t.Context(), st.Queries()); err != nil || len(pins) != 0 {
		t.Fatalf("pins %v %v, want none for a root Portal does not list", pins, err)
	}
}
