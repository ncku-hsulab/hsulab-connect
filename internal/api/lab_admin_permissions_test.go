package api_test

import (
	"bytes"
	"net/http"
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// listedMachine is the part of a Machine (list item or detail) these tests read.
type listedMachine struct {
	Name        string   `json:"name"`
	Mine        bool     `json:"mine"`
	Permissions []string `json:"permissions"`
}

// listedPermissions returns the permissions of the named item in a machines list body.
func listedPermissions(t *testing.T, r response, name string) []string {
	t.Helper()
	var list struct {
		Items []listedMachine `json:"items"`
	}
	mustJSON(t, r.body, &list)
	for _, it := range list.Items {
		if it.Name == name {
			return nonNil(it.Permissions)
		}
	}
	t.Fatalf("%s is not in the list: %s", name, r.body)
	return nil
}

// detailPermissions returns the permissions of a MachineDetail body.
func detailPermissions(t *testing.T, r response) []string {
	t.Helper()
	var m listedMachine
	mustJSON(t, r.body, &m)
	return nonNil(m.Permissions)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// TestLabAdminSSHIsListedInPermissions covers the display side of PROTOCOL.md 12.7. A current administrator of a
// lab machine whose policy offers admin logins sees SSH in permissions, in the list and in the detail, because
// clients that gate SSH on that list (CLI v0.1.23) would otherwise refuse the administrator. Decisions do not read
// this list: once the policy offers no admin logins, the administrator loses the display and the certificate
// together, and the other callers see what they saw before.
func TestLabAdminSSHIsListedInPermissions(t *testing.T) {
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
	}), http.StatusCreated, "allow admins as root on pve")
	laptop := f.enrollMachine("owner", "laptop", "PERSONAL")

	// List and detail: the administrator sees SSH because the policy gives admins a login.
	r := f.call("GET", "/api/v1/machines", "admin", nil)
	f.expect(r, http.StatusOK, "admin list")
	if got := listedPermissions(t, r, "pve"); !slices.Equal(got, []string{"SSH"}) {
		t.Fatalf("admin list pve permissions = %v, want [SSH]", got)
	}
	r = f.call("GET", "/api/v1/machines/"+pve.String(), "admin", nil)
	f.expect(r, http.StatusOK, "admin detail pve")
	if got := detailPermissions(t, r); !slices.Equal(got, []string{"SSH"}) {
		t.Fatalf("admin detail pve permissions = %v, want [SSH]", got)
	}
	var detail struct {
		Mine     bool   `json:"mine"`
		GrantID  string `json:"grantId"`
		SSHLogin struct {
			Accounts []string `json:"accounts"`
		} `json:"sshLogin"`
	}
	mustJSON(t, r.body, &detail)
	if detail.Mine || detail.GrantID != "admin" || len(detail.SSHLogin.Accounts) != 1 || detail.SSHLogin.Accounts[0] != "root" {
		t.Fatalf("admin detail pve %+v", detail)
	}
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	r = f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub, "deviceKeyId": f.users["admin"].dkID.String(), "account": "root"})
	f.expect(r, http.StatusOK, "admin certificate")

	// The policy stops offering admin logins (a new signed version): the display goes with the decision.
	f.expect(f.uploadPolicy("admin", pve, "admin", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
		p.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: []string{}}
	}), http.StatusCreated, "remove admin logins from pve")
	r = f.call("GET", "/api/v1/machines", "admin", nil)
	f.expect(r, http.StatusOK, "admin list without admin logins")
	if got := listedPermissions(t, r, "pve"); len(got) != 0 {
		t.Fatalf("admin list pve permissions without admin logins = %v, want none", got)
	}
	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": pve.String(), "publicKey": pub, "deviceKeyId": f.users["admin"].dkID.String(), "account": "root"}),
		http.StatusForbidden, "ssh_not_granted")

	// Restore the admin logins for the member and personal-machine checks below.
	f.expect(f.uploadPolicy("admin", pve, "admin", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
		p.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: []string{"root"}}
	}), http.StatusCreated, "allow admins as root on pve again")

	// A member sees a lab machine with no permissions.
	r = f.call("GET", "/api/v1/machines", "member", nil)
	f.expect(r, http.StatusOK, "member list")
	if got := listedPermissions(t, r, "pve"); len(got) != 0 {
		t.Fatalf("member list pve permissions = %v, want none", got)
	}
	r = f.call("GET", "/api/v1/machines/"+pve.String(), "member", nil)
	f.expect(r, http.StatusOK, "member detail pve")
	if got := detailPermissions(t, r); len(got) != 0 {
		t.Fatalf("member detail pve permissions = %v, want none", got)
	}

	// An administrator viewing someone else's personal machine gets no SSH: no grant and no admin login there.
	r = f.call("GET", "/api/v1/machines/"+laptop.String(), "admin", nil)
	f.expect(r, http.StatusOK, "admin detail laptop")
	if got := detailPermissions(t, r); len(got) != 0 {
		t.Fatalf("admin detail laptop permissions = %v, want none", got)
	}

	// The owner keeps the full set on their personal machine.
	r = f.call("GET", "/api/v1/machines/"+laptop.String(), "owner", nil)
	f.expect(r, http.StatusOK, "owner detail laptop")
	if got := detailPermissions(t, r); !slices.Equal(got, []string{"VIEW", "FORWARD", "SSH"}) {
		t.Fatalf("owner detail laptop permissions = %v, want all", got)
	}
}
