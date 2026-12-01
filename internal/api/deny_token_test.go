package api_test

import (
	"net/http"
	"testing"
)

// TestDenyTokenRefusedAfterSignerRemoved: a deny token is issued to an administrator of a LAB machine, which is a signer
// of that machine. If the administrator loses the role before the token is used, the deny is refused with 403
// not_a_signer and the request stays pending. Ownership is moved away from the administrator first, so the administrator
// role is the only way the recipient was a signer. The token is not consumed by the refusal, so once the role is back the
// same token still works (H, deny-by-token re-check at use time).
func TestDenyTokenRefusedAfterSignerRemoved(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("admin", "labdeny", "LAB")
	grantee := f.users["grantee"]
	r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"FORWARD"}, "reason": "deny token test",
		"deviceKeyId": grantee.dkID.String(), "durationSec": 3600,
	})
	f.expect(r, http.StatusCreated, "create request")
	var req struct {
		ID string `json:"id"`
	}
	mustJSON(t, r.body, &req)
	token := f.actionTokenFor(req.ID, "admin")

	setAdmin := func(v bool) {
		t.Helper()
		if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = $1 WHERE username = 'admin'", v); err != nil {
			t.Fatal(err)
		}
	}
	// The machine's owner is the administrator who created it, which would keep the token valid on ownership alone.
	// Ownership moves to another account, so only the administrator role could still make the recipient a signer.
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE machines SET owner_user_id = $1 WHERE id = $2", f.users["owner"].id, gpu); err != nil {
		t.Fatal(err)
	}
	setAdmin(false)
	r = f.callWith("POST", "/api/v1/requests/"+req.ID+"/deny", "", map[string]any{"actionToken": token}, nil)
	expectProblem(t, r, http.StatusForbidden, "not_a_signer")
	var status string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT status FROM machine_access_requests WHERE id = $1", req.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "PENDING" {
		t.Fatalf("refused deny changed the request to %s", status)
	}

	// The refusal did not use the token: restored as an administrator, the same token denies the request.
	setAdmin(true)
	f.expect(f.callWith("POST", "/api/v1/requests/"+req.ID+"/deny", "", map[string]any{"actionToken": token}, nil),
		http.StatusOK, "deny with the same token after the role is restored")
}
