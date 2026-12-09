package directory_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestAdminRemovedIsOneEvent checks PROTOCOL.md 12.28: a trusted administrator who stays ACTIVE but loses the admin flag
// is one admin_removed access change, fed live and cleared in the same transaction (the relay cuts the person's admin
// streams and pushes the directory proof; the snapshot never replays it). The user is not disabled: their own grants
// stay. Applying the same snapshot again records nothing.
func TestAdminRemovedIsOneEvent(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	admin, member := uuid.New(), uuid.New()
	pub := []byte(strings.Repeat("k", 32))
	root := policy.KeyIDFor(pub)
	adminRow := userRow(admin, "admin", "ACTIVE")
	adminRow["admin"] = true
	adminRow["passkeyKeyIds"] = []string{root}
	first := snapshotInput{
		Users:           []map[string]any{adminRow, userRow(member, "member", "ACTIVE")},
		Roles:           []map[string]any{},
		RevokedSessions: []map[string]any{},
		MachineRoutes:   []map[string]any{},
	}
	p.serve(p.sign(t, 1, first))
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(t.Context(), `INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq) VALUES ($1, 'PASSKEY', $2, 'root', 0)`, admin, pub); err != nil {
		t.Fatal(err)
	}

	demoted := first
	plain := userRow(admin, "admin", "ACTIVE")
	plain["passkeyKeyIds"] = []string{root}
	demoted.Users = []map[string]any{plain, userRow(member, "member", "ACTIVE")}
	for gen := int64(2); gen <= 3; gen++ {
		p.serve(p.sign(t, gen, demoted))
		if err := client.PollOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	live := "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'admin_removed' AND payload->>'userId' = $1"
	if n := countWhere(t, st, live+" AND NOT coalesce((payload->>'cleared')::boolean, false)", admin.String()); n != 1 {
		t.Fatalf("admin_removed fed %d times, want once", n)
	}
	if n := countWhere(t, st, live+" AND (payload->>'cleared')::boolean", admin.String()); n != 1 {
		t.Fatalf("admin_removed cleared item %d, want 1", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM access_changes WHERE kind = 'admin_removed' AND cleared_at IS NULL"); n != 0 {
		t.Fatalf("admin_removed left in force: %d", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM access_changes WHERE kind = 'user_disabled' AND user_id = $1", admin); n != 0 {
		t.Fatal("a demoted administrator is not a disabled user")
	}
}
