package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// enableSharedServer turns on shared-server mode and maps account alice to the owner.
func enableSharedServer(t *testing.T, f *fixture, gpu uuid.UUID, on bool) {
	t.Helper()
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.SharedServer.Enabled = on
		p.SSH.AccountMap = []policy.AccountMap{{
			Grantee:  policy.Grantee{Type: "user", ID: f.users["owner"].id.String(), ChainRootKeyID: policy.KeyIDFor(f.users["owner"].pub)},
			Accounts: []string{"alice"},
		}}
	}), http.StatusCreated, "shared server policy")
}

func feedCount(t *testing.T, f *fixture, kind string, machine uuid.UUID) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM feed_items WHERE kind = $1 AND machine_id = $2", kind, machine).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAccountConfirmationPendingAndApprove: a pending confirmation is not relayed until the same person
// approves it; an approved-at-once confirmation is relayed immediately; other people and unmapped accounts
// are refused; shared-server mode off refuses everything.
func TestAccountConfirmationPendingAndApprove(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	enableSharedServer(t, f, gpu, true)
	base := "/api/v1/machines/" + gpu.String() + "/account-confirmations"

	r := f.call("POST", base, "owner", map[string]any{"account": "alice", "pending": true})
	f.expect(r, http.StatusAccepted, "pending confirmation")
	var pending struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	mustJSON(t, r.body, &pending)
	if pending.Status != "pending" {
		t.Fatalf("status %q, want pending", pending.Status)
	}
	if n := feedCount(t, f, "account_confirm", gpu); n != 0 {
		t.Fatalf("pending confirmation relayed before approval: %d feed items", n)
	}

	r = f.call("GET", base+"/"+pending.ID, "owner", nil)
	f.expect(r, http.StatusOK, "read pending")
	var got struct {
		Status string `json:"status"`
		Code   any    `json:"code"`
	}
	mustJSON(t, r.body, &got)
	if got.Status != "pending" || got.Code != nil {
		t.Fatalf("pending read: %s", r.body)
	}

	expectProblem(t, f.call("POST", base+"/"+pending.ID+"/approve", "member", nil), http.StatusNotFound, "")
	r = f.call("POST", base+"/"+pending.ID+"/approve", "owner", nil)
	f.expect(r, http.StatusAccepted, "approve")
	if n := feedCount(t, f, "account_confirm", gpu); n != 1 {
		t.Fatalf("approved confirmation feed items = %d, want 1", n)
	}
	expectProblem(t, f.call("POST", base+"/"+pending.ID+"/approve", "owner", nil), http.StatusConflict, "confirmation_not_pending")

	r = f.call("POST", base, "owner", map[string]any{"account": "alice"})
	f.expect(r, http.StatusAccepted, "approved at once")
	var direct struct {
		Status string `json:"status"`
	}
	mustJSON(t, r.body, &direct)
	if direct.Status != "approved" || feedCount(t, f, "account_confirm", gpu) != 2 {
		t.Fatalf("direct confirmation: %s, feed %d", r.body, feedCount(t, f, "account_confirm", gpu))
	}

	expectProblem(t, f.call("POST", base, "owner", map[string]any{"account": "bob"}), http.StatusForbidden, "account_not_mapped")
	expectProblem(t, f.call("POST", base, "owner", map[string]any{"account": "Root"}), http.StatusBadRequest, "account_invalid")

	enableSharedServer(t, f, gpu, false)
	expectProblem(t, f.call("POST", base, "owner", map[string]any{"account": "alice"}), http.StatusUnprocessableEntity, "shared_server_disabled")
}

// TestPortalKeyPinsRemoved: the daemon trusts only the Portal key set it fetches from Portal (PROTOCOL.md 12.22), so
// Connect has no pin route and no pin feed kind.
func TestPortalKeyPinsRemoved(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	rec := f.call("POST", "/api/v1/machines/"+gpu.String()+"/portal-key-pins", "owner", map[string]any{})
	if rec.status != http.StatusNotFound && rec.status != http.StatusMethodNotAllowed {
		t.Fatalf("pin route answered %d, want it gone", rec.status)
	}
	if _, err := store.AppendFeed(t.Context(), f.st.Queries(), "portal_key_pin", &gpu, map[string]any{}); err == nil {
		t.Fatal("a portal_key_pin feed item was accepted")
	}
}

// TestAccountRemovalStatusIsQueued: a removal is queued (not dropped when the machine is offline) and its
// status is readable by the owner.
func TestAccountRemovalStatusIsQueued(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	removalID := uuid.NewString()
	env := f.signEd(f.users["owner"], policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: removalID, MachineID: gpu.String(),
		Accounts: []policy.AccountRemoved{{Username: "alice"}}, IssuedAt: policy.NewTimestamp(time.Now()),
	})
	base := "/api/v1/machines/" + gpu.String() + "/account-removals"
	r := f.call("POST", base, "owner", env)
	f.expect(r, http.StatusAccepted, "removal")
	r = f.call("GET", base+"/"+removalID, "owner", nil)
	f.expect(r, http.StatusOK, "removal status")
	var st struct {
		Status    string  `json:"status"`
		ErrorCode *string `json:"errorCode"`
	}
	mustJSON(t, r.body, &st)
	if st.Status != "queued" || st.ErrorCode != nil {
		t.Fatalf("removal status: %s", r.body)
	}
	expectProblem(t, f.call("GET", base+"/"+uuid.NewString(), "owner", nil), http.StatusNotFound, "")
	expectProblem(t, f.call("GET", base+"/"+removalID, "member", nil), http.StatusNotFound, "not_found")
}

// TestMachineLinkIsOwnerOnly: only the owner may upload a MACHINE link.
func TestMachineLinkIsOwnerOnly(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	expectProblem(t, f.call("POST", "/api/v1/machines/"+gpu.String()+"/machine-links", "admin", map[string]any{}), http.StatusForbidden, "not_owner")
}
