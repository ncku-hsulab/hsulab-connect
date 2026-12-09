package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestAdminClaimAloneGrantsNothing checks that administrator rights follow the directory mirror, not the token's
// admin claim: a token that still says admin, for a user whose mirror flag Portal has cleared, gets no lab access.
func TestAdminClaimAloneGrantsNothing(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	pve := f.enrollMachine("admin", "pve", "LAB")
	f.expect(f.uploadPolicy("admin", pve, "admin", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
		p.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: []string{"root"}}
	}), http.StatusCreated, "allow admins as root")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub, "deviceKeyId": f.users["admin"].dkID.String(), "account": "root"}),
		http.StatusOK, "admin certificate while the mirror says admin")

	// The mirror loses the flag; the token (f.users admin stays true) still carries the admin claim.
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = false WHERE username = 'admin'"); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub, "deviceKeyId": f.users["admin"].dkID.String(), "account": "root"}),
		http.StatusForbidden, "ssh_not_granted")
}
