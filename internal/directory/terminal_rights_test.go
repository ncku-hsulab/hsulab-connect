package directory_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// seedTerminalKey inserts a live browser terminal key of user on machine, the row the API stores. tag makes the key ID
// unique per key.
func seedTerminalKey(t *testing.T, st *store.Store, user, machine uuid.UUID, tag string) {
	t.Helper()
	keyID := "sha256:" + strings.Repeat(tag, 64)
	pub := []byte(strings.Repeat(tag, 32))
	if _, err := st.Pool().Exec(t.Context(), `INSERT INTO terminal_keys
		(user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document, issued_at, open_until, expires_at)
		VALUES ($1, $2, $3, $4, $4, 'terminal', $5, $6, '\x00', now(), now() + interval '10 minutes', now() + interval '1 hour')`,
		user, machine, keyID, pub, "sid-"+tag, "sha256:"+strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
}

// TestDemotionEndsTerminalKeys checks that a user who loses administrator rights while still ACTIVE has their live
// terminal keys revoked with reason rights_reduced, fed to the relay and audited once; other users keep theirs.
func TestDemotionEndsTerminalKeys(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	admin, member := uuid.New(), uuid.New()
	adminRow := userRow(admin, "admin", "ACTIVE")
	adminRow["admin"] = true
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
	machine := storetest.SeedMachine(t, st, "lab-pve")
	seedTerminalKey(t, st, admin, machine, "a")
	seedTerminalKey(t, st, member, machine, "b")

	demoted := first
	plain := userRow(admin, "admin", "ACTIVE")
	plain["admin"] = false
	demoted.Users = []map[string]any{plain, userRow(member, "member", "ACTIVE")}
	p.serve(p.sign(t, 2, demoted))
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM terminal_keys WHERE user_id = $1 AND revoke_reason = 'rights_reduced'", admin); n != 1 {
		t.Fatalf("demoted user's terminal key not revoked: %d", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM terminal_keys WHERE user_id = $1 AND revoked_at IS NULL", member); n != 1 {
		t.Fatalf("other user's terminal key was revoked")
	}
	if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'session_key' AND payload->>'reason' = 'rights_reduced'"); n != 1 {
		t.Fatalf("device_key feed item with rights_reduced missing: %d", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM audit_events WHERE action = 'terminal_key.revoked' AND subject = $1", admin.String()); n != 1 {
		t.Fatalf("terminal_key.revoked audit missing: %d", n)
	}

	// The same snapshot again changes nothing: no second revocation, feed item or audit event.
	p.serve(p.sign(t, 3, demoted))
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'session_key' AND payload->>'reason' = 'rights_reduced'"); n != 1 {
		t.Fatalf("rights_reduced emitted again: %d", n)
	}
}
