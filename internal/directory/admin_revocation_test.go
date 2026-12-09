package directory_test

import (
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// seedRosterVersion stores an administrator roster version naming the given users (the payload decodes; the signature is
// not checked here, the notification reads only the administrators and revokedSigners).
func seedRosterVersion(t *testing.T, st *store.Store, version int, admins ...uuid.UUID) {
	t.Helper()
	var list []policy.SignerChain
	for _, a := range admins {
		list = append(list, policy.SignerChain{UserID: a.String(), RootKeyID: "sha256:root-" + a.String()})
	}
	raw, err := json.Marshal(map[string]any{"type": "hsulab.admin-roster/1", "version": version, "admins": list, "revokedSigners": []any{}, "issuedAt": time.Now().UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]any{"payload": policy.EncodeBase64URL(raw), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(t.Context(),
		"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES ($1, $2, $3, now(), $4)",
		version, "seeded-"+string(rune('a'+version)), envelope, uuid.New()); err != nil {
		t.Fatal(err)
	}
}

// TestDirectoryRevocationOfAdminKeyNotifies: the directory's automation revocation (a path that is not the API) notifies the
// current roster administrators of each revoked key of a past administrator, once per key. A user who was never an
// administrator gets no notification.
func TestDirectoryRevocationOfAdminKeyNotifies(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	p := newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	formerAdmin, removedBot, person := uuid.New(), uuid.New(), uuid.New()

	// Version 1 named the former administrator; version 2 (current) names the person only.
	seedRosterVersion(t, st, 1, formerAdmin)
	seedRosterVersion(t, st, 2, person)

	base := snapshotInput{Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{}}
	active := base
	active.Users = []map[string]any{
		withAutomation(userRow(formerAdmin, "ci-bot", "ACTIVE"), true),
		withAutomation(userRow(removedBot, "old-bot", "ACTIVE"), true),
		userRow(person, "person", "ACTIVE"),
	}
	p.serve(p.sign(t, 1, active))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	adminKeys := seedChain(t, st, formerAdmin)
	seedChain(t, st, removedBot)

	gone := base
	gone.Users = []map[string]any{
		withAutomation(userRow(formerAdmin, "ci-bot", "DISABLED"), true),
		withAutomation(userRow(removedBot, "old-bot", "DISABLED"), true),
		userRow(person, "person", "DISABLED"),
	}
	// The person is an active administrator in the current roster, so the person is still the recipient.
	gone.Users[2] = userRow(person, "person", "ACTIVE")
	p.serve(p.sign(t, 2, gone))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}

	for _, k := range adminKeys {
		keyID := policy.KeyIDFor(k.PublicKey)
		if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE id = $1 AND payload->>'topic' = 'connect.admin_key_revoked'", "connect.admin_key_revoked:"+keyID+":"+person.String()); n != 1 {
			t.Fatalf("admin key %s (%s): %d notifications to the current administrator, want 1", keyID, k.Label, n)
		}
	}
	if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE id LIKE 'connect.admin_key_revoked:%'"); n != 2 {
		t.Fatalf("admin-key notifications %d, want 2 (the former administrator's two keys, one recipient)", n)
	}
}
