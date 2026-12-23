package api_test

import (
	"bytes"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api/gen"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// sshShareFixture is a machine shared with the grantee for VIEW and SSH as accounts, mapped to mapped.
func sshShareFixture(t *testing.T, accounts, mapped []string) (f *fixture, machine uuid.UUID, pub, share string) {
	t.Helper()
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f = newFixtureWith(t, authority)
	machine = f.enrollMachine("owner", "gpu1", "PERSONAL")
	if pub, _, err = ed25519Key(t); err != nil {
		t.Fatal(err)
	}
	g := grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub), "VIEW", "SSH")
	g.SSHAccounts = append(g.SSHAccounts, accounts...)
	f.expect(f.uploadPolicy("owner", machine, "owner", func(p *policyDoc) {
		p.SSH.Enabled, p.SSH.PortalCert = true, true
		if mapped != nil {
			p.SSH.AccountMap = []policy.AccountMap{{Grantee: g.Grantee, Accounts: mapped}}
		}
		p.Grants = append(p.Grants, g)
	}), http.StatusCreated, "share SSH")
	return f, machine, pub, g.ID
}

func (f *fixture) removeAccount(machine uuid.UUID, account string) {
	f.t.Helper()
	f.expect(f.call("POST", "/api/v1/machines/"+machine.String()+"/reductions", "owner", map[string]any{
		"kind": "remove_grantee_account", "target": f.users["grantee"].id.String() + ":" + account,
	}), http.StatusCreated, "remove account")
}

// permissionsOf reads the caller's permissions from the machine list and the detail, which must agree.
func (f *fixture) permissionsOf(name string, machine uuid.UUID) []string {
	f.t.Helper()
	r := f.call("GET", "/api/v1/machines", name, nil)
	f.expect(r, http.StatusOK, "machine list")
	var list struct {
		Items []struct {
			ID          uuid.UUID `json:"id"`
			Permissions []string  `json:"permissions"`
		} `json:"items"`
	}
	mustJSON(f.t, r.body, &list)
	var listed []string
	for _, m := range list.Items {
		if m.ID == machine {
			listed = m.Permissions
		}
	}
	var detail struct {
		Permissions []string `json:"permissions"`
	}
	r = f.call("GET", "/api/v1/machines/"+machine.String(), name, nil)
	f.expect(r, http.StatusOK, "machine detail")
	mustJSON(f.t, r.body, &detail)
	if !slices.Equal(listed, detail.Permissions) {
		f.t.Fatalf("list says %v, detail says %v", listed, detail.Permissions)
	}
	return listed
}

// TestRemovedLastAccount (PROTOCOL.md 12.31): taking a share's last SSH account ends its SSH at once, in the drafts of
// both policies, and after they are signed. The person's same-name account never takes its place.
func TestRemovedLastAccount(t *testing.T) {
	f, m, pub, share := sshShareFixture(t, []string{"lab"}, []string{"lab"})
	f.expect(f.uploadMesh("owner", m, f.meshDraftOf("owner", m)), http.StatusCreated, "mesh genesis")
	f.mustCert("grantee", m, pub, "lab")

	refused := func(when string) {
		t.Helper()
		if got := f.permissionsOf("grantee", m); !slices.Equal(got, []string{"VIEW"}) {
			t.Fatalf("%s: permissions %v", when, got)
		}
		for _, account := range []string{"lab", "grantee"} {
			expectProblem(t, f.certFor("grantee", m, pub, account, nil), http.StatusForbidden, "ssh_not_granted")
		}
		r := f.call("GET", "/api/v1/mesh-network", "owner", nil)
		f.expect(r, http.StatusOK, "map")
		var graph gen.MeshNetwork
		mustJSON(t, r.body, &graph)
		for _, g := range graph.Grants {
			if g.Ssh {
				t.Fatalf("%s: the map offers SSH: %+v", when, g)
			}
		}
	}
	f.removeAccount(m, "lab")
	refused("before a signature")

	_, _, doc := f.draftOf("owner", m)
	if len(doc.Grants) != 1 || !slices.Equal(doc.Grants[0].Permissions, []string{"VIEW"}) || len(doc.Grants[0].SSHAccounts) != 0 {
		t.Fatalf("draft grants %+v", doc.Grants)
	}
	noSSH := func(when string) {
		t.Helper()
		mesh := f.meshDraftOf("owner", m)
		i := slices.IndexFunc(mesh.Grants, func(g docs.Grant) bool { return g.ID == share })
		if i < 0 || len(mesh.Grants[i].SSHAccounts) != 0 || len(mesh.Grants[i].Ports.Ranges) != 0 {
			t.Fatalf("%s: Mesh draft %+v", when, mesh.Grants)
		}
	}
	noSSH("while the reduction is active")
	f.expect(f.uploadPolicy("owner", m, "owner", nil), http.StatusCreated, "sign the draft")
	refused("after the signature")
	noSSH("after the machine policy cleared the reduction")
}

// TestUnnamedShareKeepsSSH: a share that names no account on purpose still gives its person every login of theirs. Only
// the removed one goes, and SSH goes with the last.
func TestUnnamedShareKeepsSSH(t *testing.T) {
	f, m, pub, _ := sshShareFixture(t, nil, []string{"lab", "data"})
	f.mustCert("grantee", m, pub, "lab")
	f.removeAccount(m, "lab")
	expectProblem(t, f.certFor("grantee", m, pub, "lab", nil), http.StatusForbidden, "ssh_account_not_granted")
	f.mustCert("grantee", m, pub, "data")
	if _, _, doc := f.draftOf("owner", m); !slices.Contains(doc.Grants[0].Permissions, "SSH") {
		t.Fatalf("draft took SSH with one of two accounts: %+v", doc.Grants)
	}
	f.expect(f.uploadPolicy("owner", m, "owner", nil), http.StatusCreated, "sign the draft")
	f.mustCert("grantee", m, pub, "data")

	f, m, pub, _ = sshShareFixture(t, nil, nil)
	f.mustCert("grantee", m, pub, "grantee")
	f.removeAccount(m, "grantee")
	expectProblem(t, f.certFor("grantee", m, pub, "grantee", nil), http.StatusForbidden, "ssh_account_not_granted")
	f.expect(f.uploadPolicy("owner", m, "owner", nil), http.StatusCreated, "sign the draft")
	expectProblem(t, f.certFor("grantee", m, pub, "grantee", nil), http.StatusForbidden, "ssh_not_granted")
}

// TestRemovedRoleAccount: an account taken from a role is gone for its members at once, also when the role's grant names
// no account and the account map alone gives the login. An account the person has by themselves stays theirs.
func TestRemovedRoleAccount(t *testing.T) {
	f, m, pub, _ := sshShareFixture(t, []string{"own"}, []string{"own"})
	role := grantDoc(f.roleLab.String(), "role", "", "VIEW", "SSH")
	f.expect(f.uploadPolicy("owner", m, "owner", func(p *policyDoc) {
		p.SSH.AccountMap = append(p.SSH.AccountMap, policy.AccountMap{Grantee: role.Grantee, Accounts: []string{"lab"}})
		p.Grants = append(p.Grants, role)
	}), http.StatusCreated, "share SSH with the role")
	f.mustCert("grantee", m, pub, "lab")

	f.expect(f.call("POST", "/api/v1/machines/"+m.String()+"/reductions", "owner", map[string]any{
		"kind": "remove_grantee_account", "target": f.roleLab.String() + ":lab",
	}), http.StatusCreated, "remove the role's account")
	expectProblem(t, f.certFor("grantee", m, pub, "lab", nil), http.StatusForbidden, "ssh_account_not_granted")
	f.mustCert("grantee", m, pub, "own")

	f.expect(f.uploadPolicy("owner", m, "owner", nil), http.StatusCreated, "sign the draft")
	expectProblem(t, f.certFor("grantee", m, pub, "lab", nil), http.StatusForbidden, "ssh_account_not_granted")
	f.mustCert("grantee", m, pub, "own")
}

// TestRemovedRoleAccountIsNotConfirmed: a shared-server account is confirmed only through a grant that still gives it. The
// person's own map entry names it too, but only the role's grant allowed it.
func TestRemovedRoleAccountIsNotConfirmed(t *testing.T) {
	f, m, _, _ := sshShareFixture(t, []string{"own"}, []string{"own", "lab"})
	role := grantDoc(f.roleLab.String(), "role", "", "VIEW", "SSH")
	role.SSHAccounts = []string{"lab"}
	f.expect(f.uploadPolicy("owner", m, "owner", func(p *policyDoc) {
		p.SSH.SharedServer.Enabled = true
		p.Grants = append(p.Grants, role)
	}), http.StatusCreated, "share SSH with the role")
	confirm := func() response {
		return f.call("POST", "/api/v1/machines/"+m.String()+"/account-confirmations", "grantee", map[string]any{"account": "lab", "pending": true})
	}
	f.expect(confirm(), http.StatusAccepted, "confirm through the role")
	f.expect(f.call("POST", "/api/v1/machines/"+m.String()+"/reductions", "owner", map[string]any{
		"kind": "remove_grantee_account", "target": f.roleLab.String() + ":lab",
	}), http.StatusCreated, "remove the role's account")
	expectProblem(t, confirm(), http.StatusForbidden, "account_not_mapped")
}
