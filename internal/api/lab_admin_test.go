package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestLabMachineBelongsToTheLab covers the 2026-12-08 decision: a LAB machine is not owned by the
// administrator who enrolled it. Current administrators get the policy's adminsAllowed.sshAccounts
// (root) under the "admin" pseudo-grant and an "admin" access-view entry; members are refused; and the
// enroller loses everything once they are no longer an administrator.
func TestLabMachineBelongsToTheLab(t *testing.T) {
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
	r := f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub})
	f.expect(r, http.StatusOK, "admin certificate")
	var cert struct {
		Principals []string `json:"principals"`
		KeyID      string   `json:"keyId"`
	}
	mustJSON(t, r.body, &cert)
	if len(cert.Principals) != 1 || cert.Principals[0] != "root" || !strings.Contains(cert.KeyID, ":admin:") {
		t.Fatalf("admin certificate %+v", cert)
	}

	r = f.call("GET", "/api/v1/machines/"+pve.String(), "admin", nil)
	f.expect(r, http.StatusOK, "detail")
	var detail struct {
		Mine     bool   `json:"mine"`
		GrantID  string `json:"grantId"`
		SSHLogin struct {
			Accounts []string `json:"accounts"`
		} `json:"sshLogin"`
	}
	mustJSON(t, r.body, &detail)
	if detail.Mine || detail.GrantID != "admin" || len(detail.SSHLogin.Accounts) != 1 || detail.SSHLogin.Accounts[0] != "root" {
		t.Fatalf("lab detail for admin %+v", detail)
	}

	var raw []byte
	if err := f.st.Pool().QueryRow(t.Context(), `SELECT entries FROM access_view_state WHERE owner_user_id = $1`, f.users["admin"].id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		MachineID   string   `json:"machineId"`
		GrantID     string   `json:"grantId"`
		SSH         bool     `json:"ssh"`
		SSHAccounts []string `json:"sshAccounts"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].MachineID != pve.String() || entries[0].GrantID != "admin" || !entries[0].SSH ||
		len(entries[0].SSHAccounts) != 1 || entries[0].SSHAccounts[0] != "root" {
		t.Fatalf("admin access view %s", raw)
	}

	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "member", map[string]any{"machineId": pve.String(), "publicKey": pub}),
		http.StatusForbidden, "ssh_not_granted")

	// The enroller stops being an administrator (Portal's token and the directory mirror): no owner rights
	// are left behind.
	f.users["admin"].admin = false
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = false WHERE username = 'admin'"); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub}),
		http.StatusForbidden, "ssh_not_granted")
}
