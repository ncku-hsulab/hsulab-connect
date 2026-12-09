package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
)

// TestReductionsFoldAndClear covers U1-U4 (PROTOCOL.md 12.1a): validation and authorization, the feed
// item, the draft that folds the reduction in, and the clearing once a later version is accepted.
func TestReductionsFoldAndClear(t *testing.T) {
	f := newFixture(t)
	m := f.enrollMachine("owner", "box1", "PERSONAL") // genesis publishes the service "jupyter"
	path := "/api/v1/machines/" + m.String() + "/reductions"

	r := f.call("POST", path, "owner", map[string]any{"kind": "remove_service", "target": "Not A Name"})
	expectProblem(t, r, http.StatusUnprocessableEntity, "reduction_target")
	r = f.call("POST", path, "owner", map[string]any{"kind": "disable_ssh", "target": "x"})
	expectProblem(t, r, http.StatusUnprocessableEntity, "reduction_target")
	r = f.call("POST", path, "member", map[string]any{"kind": "disable_ssh"})
	expectProblem(t, r, http.StatusNotFound, "not_found") // no visibility on a personal machine

	f.expect(f.call("POST", path, "owner", map[string]any{"kind": "remove_service", "target": "jupyter"}), http.StatusCreated, "reduction")

	// The draft folds the reduction in: the service is gone from the next document.
	_, _, doc := f.draftOf("owner", m)
	if len(doc.Services) != 0 {
		t.Fatalf("draft still publishes %v after remove_service", doc.Services)
	}
	var feedItems int
	if err := f.st.Pool().QueryRow(t.Context(),
		"SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND machine_id = $1 AND payload->>'changeKind' = 'remove_service'", m).Scan(&feedItems); err != nil {
		t.Fatal(err)
	}
	if feedItems != 1 {
		t.Fatalf("reduction feed items: %d, want 1", feedItems)
	}

	// Accepting a version clears every reduction Connect accepted before it, by acceptance order. The signer-chosen
	// issuedAt plays no part: this version is dated before the reduction and still supersedes it (S1, 12.20).
	version, head, folded := f.draftOf("owner", m)
	folded.Version = uint64(version)
	folded.PrevHash = head
	backdated := policy.NewTimestamp(time.Now().Add(-2 * time.Minute))
	folded.IssuedAt = backdated
	f.expect(f.call("POST", "/api/v1/machines/"+m.String()+"/policy", "owner", f.signEd(f.users["owner"], folded)),
		http.StatusCreated, "upload folded policy")
	var active int
	if err := f.st.Pool().QueryRow(t.Context(),
		"SELECT count(*) FROM access_changes WHERE machine_id = $1 AND cleared_at IS NULL", m).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("active reductions after a later version: %d, want 0", active)
	}
}

// TestAccessViewRoleGrants covers item 5: a grant to a role reaches each member of the role through the
// directory mirror, and the owner's view does not depend on the grantee's own user grant.
func TestAccessViewRoleGrants(t *testing.T) {
	f := newFixture(t)
	m := f.enrollMachine("owner", "box2", "PERSONAL")
	grant := uuid.New()
	if _, err := f.st.Pool().Exec(t.Context(),
		`INSERT INTO machine_grants (id, machine_id, grantee_role_id, permissions, policy_version) VALUES ($1, $2, $3, ARRAY['VIEW'], 1)`,
		grant, m, f.roleLab); err != nil {
		t.Fatal(err)
	}
	member := f.users["grantee"].id
	if entries := viewEntries(t, f, member); !containsEntry(entries, m.String(), grant.String()) {
		t.Fatalf("role member's view lacks the role grant: %s", entries)
	}
	// Someone outside the role gets nothing from it.
	if containsEntry(viewEntries(t, f, f.users["member"].id), m.String(), grant.String()) {
		t.Fatal("a user outside the role sees the role grant")
	}
}

// viewEntries computes a user's AccessView entries as connect-api answers the relay (PROTOCOL.md 12.17).
func viewEntries(t *testing.T, f *fixture, user uuid.UUID) []byte {
	t.Helper()
	views, err := (&accessview.Cache{}).Views(t.Context(), f.st, []uuid.UUID{user})
	if err != nil || len(views) != 1 {
		t.Fatalf("access view of %s: %v", user, err)
	}
	return views[0].Entries
}

// containsEntry reports whether an AccessView entries document has the machine under the grant.
func containsEntry(raw []byte, machine, grant string) bool {
	var entries []accessview.Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return false
	}
	for _, e := range entries {
		if e.MachineID == machine && e.GrantID == grant {
			return true
		}
	}
	return false
}
