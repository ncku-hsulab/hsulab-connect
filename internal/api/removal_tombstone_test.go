package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// queueRemoval posts a signed account removal for the machine and returns its removalId.
func queueRemoval(t *testing.T, f *fixture, machine uuid.UUID, account string) string {
	t.Helper()
	removalID := uuid.NewString()
	env := f.signEd(f.users["owner"], policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: removalID, MachineID: machine.String(),
		Accounts: []policy.AccountRemoved{{Username: account}}, IssuedAt: policy.NewTimestamp(time.Now()),
	})
	f.expect(f.call("POST", "/api/v1/machines/"+machine.String()+"/account-removals", "owner", env), http.StatusAccepted, "queue removal")
	return removalID
}

// TestDeleteWaitsForAccountRemoval: a machine with a queued account removal is not removed while the removal
// is pending and the caller keeps the accounts; queueing it keeps a tombstone (the daemon still gets the
// removal), and an account removal that is not queued is refused.
func TestDeleteWaitsForAccountRemoval(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	removalID := queueRemoval(t, f, gpu, "alice")
	base := "/api/v1/machines/" + gpu.String() + "/delete"

	expectProblem(t, f.call("POST", base, "owner", map[string]any{
		"confirmName": "gpu1", "accountRemovalId": removalID, "accounts": "keep",
	}), http.StatusConflict, "account_removal_pending")
	expectProblem(t, f.call("POST", base, "owner", map[string]any{
		"confirmName": "gpu1", "accounts": "queue",
	}), http.StatusUnprocessableEntity, "account_removal_required")
	expectProblem(t, f.call("POST", base, "owner", map[string]any{
		"confirmName": "gpu1", "accountRemovalId": uuid.NewString(), "accounts": "queue",
	}), http.StatusUnprocessableEntity, "account_removal_unknown")

	r := f.call("POST", base, "owner", map[string]any{
		"confirmName": "gpu1", "accountRemovalId": removalID, "accounts": "queue",
	})
	f.expect(r, http.StatusOK, "delete with queued removal")
	var out struct {
		AccountsQueued bool `json:"accountsQueued"`
	}
	mustJSON(t, r.body, &out)
	if !out.AccountsQueued {
		t.Fatalf("accountsQueued = false, want true (tombstone kept)")
	}
	if n := tombstoneCount(t, f, gpu); n != 1 {
		t.Fatalf("tombstones = %d, want 1", n)
	}
	f.expect(f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil), http.StatusNotFound, "machine removed")
}

// TestDeleteKeepsAccountsWithoutRemoval: the plain removal (accounts stay on the machine) leaves no tombstone.
func TestDeleteKeepsAccountsWithoutRemoval(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu2", "PERSONAL")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/delete", "owner",
		map[string]any{"confirmName": "gpu2", "accounts": "keep"}), http.StatusOK, "delete keep")
	if n := tombstoneCount(t, f, gpu); n != 0 {
		t.Fatalf("tombstones = %d, want 0", n)
	}
}

func tombstoneCount(t *testing.T, f *fixture, machine uuid.UUID) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM machine_tombstones WHERE machine_id = $1", machine).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
