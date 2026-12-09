package api_test

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

type certAnswer struct {
	Principals []string `json:"principals"`
	KeyID      string   `json:"keyId"`
}

// personalAdminFixture is a PERSONAL machine of "owner" with SSH and Portal certificates on.
func personalAdminFixture(t *testing.T) (*fixture, uuid.UUID, string) {
	t.Helper()
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	gpu := f.enrollMachine("owner", "gpu-lab", "PERSONAL")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.Enabled, p.SSH.PortalCert = true, true
	}), http.StatusCreated, "ssh on")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	return f, gpu, pub
}

func (f *fixture) certFor(name string, machine uuid.UUID, pub, account string, headers map[string]string) response {
	f.t.Helper()
	body := map[string]any{"machineId": machine.String(), "publicKey": pub, "deviceKeyId": f.users[name].dkID.String()}
	if account != "" {
		body["account"] = account
	}
	if headers != nil {
		return f.callWith("POST", "/api/v1/ssh/certificates", "", body, headers)
	}
	return f.call("POST", "/api/v1/ssh/certificates", name, body)
}

func (f *fixture) mustCert(name string, machine uuid.UUID, pub, account string) certAnswer {
	f.t.Helper()
	r := f.certFor(name, machine, pub, account, nil)
	f.expect(r, http.StatusOK, name+" certificate "+account)
	var c certAnswer
	mustJSON(f.t, r.body, &c)
	return c
}

// TestPersonalAdminSSH covers the 權限 acceptance list of PR ③ (PROTOCOL.md 12.28) on the API side.
func TestPersonalAdminSSH(t *testing.T) {
	f, gpu, pub := personalAdminFixture(t)

	// Nothing opens without the owner's signature: an administrator gets no certificate on a personal machine whose
	// policy lists no administrator account, and cannot sign one for themselves.
	expectProblem(t, f.certFor("admin", gpu, pub, "", nil), http.StatusForbidden, "ssh_not_granted")
	expectProblem(t, f.call("GET", "/api/v1/machines/"+gpu.String()+"/policy/draft", "admin", nil), http.StatusForbidden, "not_a_signer")
	version, head, doc := f.draftOf("owner", gpu)
	doc.Version, doc.PrevHash, doc.IssuedAt = uint64(version), head, policy.NewTimestamp(time.Now())
	policy.SetAdminAccounts(&doc, []string{"bob"})
	if r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "admin", f.signEd(f.users["admin"], doc)); r.status < 400 {
		t.Fatalf("an administrator signed a personal machine's policy: %d %s", r.status, r.body)
	}

	// Forward on gives no SSH.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminForward(p, true) }), http.StatusCreated, "forward on")
	expectProblem(t, f.certFor("admin", gpu, pub, "", nil), http.StatusForbidden, "ssh_not_granted")

	// Admin SSH as bob, signed by the owner. Forward stays as it was.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminAccounts(p, []string{"bob"}) }), http.StatusCreated, "admin ssh bob")
	c := f.mustCert("admin", gpu, pub, "")
	if !slices.Equal(c.Principals, []string{"bob"}) || !strings.Contains(c.KeyID, ":admin:") {
		t.Fatalf("admin certificate %+v", c)
	}
	if c := f.mustCert("admin", gpu, pub, "bob"); !slices.Equal(c.Principals, []string{"bob"}) {
		t.Fatalf("account certificate %+v", c)
	}
	// Root only when the policy lists it.
	expectProblem(t, f.certFor("admin", gpu, pub, "root", nil), http.StatusForbidden, "ssh_account_not_granted")

	// A non-administrator does not benefit from the administrators' accounts.
	expectProblem(t, f.certFor("member", gpu, pub, "", nil), http.StatusForbidden, "ssh_not_granted")
	expectProblem(t, f.certFor("member", gpu, pub, "bob", nil), http.StatusForbidden, "ssh_not_granted")
	// Nor does an administrator in a weak session (email code sign-in).
	weak := map[string]string{"Authorization": "Bearer " + f.token("admin", func(c map[string]any) { c["amr"] = []string{"email"} })}
	expectProblem(t, f.certFor("admin", gpu, pub, "", weak), http.StatusForbidden, "ssh_not_granted")

	// Root on: the certificate for root names the admin source. Ownership does not move.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminRoot(p, true) }), http.StatusCreated, "root on")
	if c := f.mustCert("admin", gpu, pub, "root"); !slices.Equal(c.Principals, []string{"root"}) || !strings.Contains(c.KeyID, ":admin:") {
		t.Fatalf("root certificate %+v", c)
	}
	var detail struct {
		Mine        bool   `json:"mine"`
		Kind        string `json:"kind"`
		OwnerUserID string `json:"ownerUserId"`
		AdminAccess struct {
			Accounts []string `json:"accounts"`
			Root     bool     `json:"root"`
			Forward  bool     `json:"forward"`
		} `json:"adminAccess"`
	}
	r := f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil)
	f.expect(r, http.StatusOK, "owner detail")
	mustJSON(t, r.body, &detail)
	if !detail.Mine || detail.Kind != "PERSONAL" || detail.OwnerUserID != f.users["owner"].id.String() {
		t.Fatalf("ownership changed: %+v", detail)
	}
	if !slices.Equal(detail.AdminAccess.Accounts, []string{"bob"}) || !detail.AdminAccess.Root || !detail.AdminAccess.Forward {
		t.Fatalf("adminAccess %+v", detail.AdminAccess)
	}

	// Root off: no root certificate through the admin source, bob still works, forward is untouched.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminRoot(p, false) }), http.StatusCreated, "root off")
	expectProblem(t, f.certFor("admin", gpu, pub, "root", nil), http.StatusForbidden, "ssh_account_not_granted")
	f.mustCert("admin", gpu, pub, "bob")
	_, _, doc = f.draftOf("owner", gpu)
	if !doc.AdminsAllowed.Tunnel {
		t.Fatal("closing root changed forward")
	}

	// Admin SSH off: nothing through the admin source.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminAccounts(p, nil) }), http.StatusCreated, "admin ssh off")
	expectProblem(t, f.certFor("admin", gpu, pub, "", nil), http.StatusForbidden, "ssh_not_granted")

	// The administrator role ends: no certificate, even where the policy still lets administrators in.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminAccounts(p, []string{"bob"}) }), http.StatusCreated, "admin ssh bob again")
	f.mustCert("admin", gpu, pub, "bob")
	f.users["admin"].admin = false
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = false WHERE username = 'admin'"); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.certFor("admin", gpu, pub, "bob", nil), http.StatusForbidden, "ssh_not_granted")
}

// TestPersonalAdminSourcesStaySeparate: a person who is both an administrator and a grantee gets each account from one
// source. Closing root for administrators leaves root through their own grant, and the detail names both sources.
func TestPersonalAdminSourcesStaySeparate(t *testing.T) {
	f, gpu, pub := personalAdminFixture(t)
	admin := f.users["admin"]
	share := grantDoc(admin.id.String(), "user", policy.KeyIDFor(admin.pub), "VIEW", "SSH")
	share.SSHAccounts = []string{"root"}
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.AccountMap = append(p.SSH.AccountMap, policy.AccountMap{
			Grantee:  policy.Grantee{Type: "user", ID: admin.id.String(), ChainRootKeyID: policy.KeyIDFor(admin.pub)},
			Accounts: []string{"root"},
		})
		p.Grants = append(p.Grants, share)
		policy.SetAdminAccounts(p, []string{"bob"})
		policy.SetAdminRoot(p, true)
	}), http.StatusCreated, "share root and admin bob+root")

	// root comes from the grant (it takes precedence), bob from the admin source.
	if c := f.mustCert("admin", gpu, pub, "root"); !strings.Contains(c.KeyID, ":"+share.ID+":") {
		t.Fatalf("root should come from the share: %+v", c)
	}
	if c := f.mustCert("admin", gpu, pub, "bob"); !strings.Contains(c.KeyID, ":admin:") {
		t.Fatalf("bob should come from the admin source: %+v", c)
	}
	var detail struct {
		GrantID   string `json:"grantId"`
		SSHLogins []struct {
			Source   string   `json:"source"`
			GrantID  string   `json:"grantId"`
			Accounts []string `json:"accounts"`
		} `json:"sshLogins"`
	}
	r := f.call("GET", "/api/v1/machines/"+gpu.String(), "admin", nil)
	f.expect(r, http.StatusOK, "admin detail")
	mustJSON(t, r.body, &detail)
	if len(detail.SSHLogins) != 2 || detail.SSHLogins[0].Source != "grant" || detail.SSHLogins[1].Source != "admin" ||
		!slices.Equal(detail.SSHLogins[1].Accounts, []string{"bob", "root"}) || detail.GrantID != share.ID {
		t.Fatalf("sources %+v", detail)
	}

	// Root closed for administrators: root still works through the share, which names the grant.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminRoot(p, false) }), http.StatusCreated, "root off")
	if c := f.mustCert("admin", gpu, pub, "root"); !strings.Contains(c.KeyID, ":"+share.ID+":") {
		t.Fatalf("root through the share after closing admin root: %+v", c)
	}
	// Administrator SSH closed: the share is unrelated and stays.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { policy.SetAdminAccounts(p, nil) }), http.StatusCreated, "admin ssh off")
	f.mustCert("admin", gpu, pub, "root")
	expectProblem(t, f.certFor("admin", gpu, pub, "bob", nil), http.StatusForbidden, "ssh_account_not_granted")
}

// TestLabAdminLegacyAnswerUnchanged: a request without an account on a lab machine still gets the administrators'
// accounts first, as clients before v0.20.0 expect.
func TestLabAdminLegacyAnswerUnchanged(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	pve := f.enrollMachine("admin", "pve", "LAB")
	f.expect(f.uploadPolicy("admin", pve, "admin", func(p *policyDoc) {
		p.SSH.Enabled, p.SSH.PortalCert = true, true
		p.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: []string{"root"}}
	}), http.StatusCreated, "lab root")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	if c := f.mustCert("admin", pve, pub, ""); !slices.Equal(c.Principals, []string{"root"}) || !strings.Contains(c.KeyID, ":admin:") {
		t.Fatalf("lab legacy %+v", c)
	}
}
