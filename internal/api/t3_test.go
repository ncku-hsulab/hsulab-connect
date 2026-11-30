package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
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

// TestPortalKeyPinRollback: a signed pin is stored and delivered; an older pin is refused as a rollback.
func TestPortalKeyPinRollback(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	kid := "sha256:" + strings.Repeat("a", 64)
	pin := func(at time.Time) policy.Envelope {
		return f.signEd(f.users["owner"], policy.PortalKeyPin{Type: policy.TypePortalKeyPin, Kids: []string{kid}, IssuedAt: policy.NewTimestamp(at)})
	}
	base := "/api/v1/machines/" + gpu.String() + "/portal-key-pins"
	f.expect(f.call("POST", base, "owner", pin(time.Now())), http.StatusAccepted, "pin")
	expectProblem(t, f.call("POST", base, "owner", pin(time.Now().Add(-time.Hour))), http.StatusConflict, "portal_key_pin_rollback")
	if n := feedCount(t, f, "portal_key_pin", gpu); n != 1 {
		t.Fatalf("portal_key_pin feed items = %d, want 1", n)
	}
	expectProblem(t, f.call("POST", base, "member", pin(time.Now())), http.StatusNotFound, "not_found")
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
