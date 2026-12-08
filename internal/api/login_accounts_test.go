package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestLoginAccountsOnlyForManagers checks that the machine's login account list (PROTOCOL.md 12.5) reaches the
// owner of a personal machine and the administrators of a lab machine, and no one else: not an administrator of
// someone else's personal machine, not a grantee, not a plain member of a lab machine.
func TestLoginAccountsOnlyForManagers(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	pve := f.enrollMachine("admin", "pve", "LAB")
	f.expect(f.uploadPolicy("admin", pve, "admin", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable ssh on the lab machine")

	for _, id := range []uuid.UUID{gpu, pve} {
		if _, err := f.st.Pool().Exec(t.Context(), `UPDATE machines SET sshd_status = $2::jsonb, sshd_status_at = now() WHERE id = $1`, id,
			`{"listening":true,"hostKeys":true,"accounts":[],"loginAccounts":["alice","owner"],"loginAccountsReported":true}`); err != nil {
			t.Fatal(err)
		}
	}

	// loginAccounts is a list for managers and null otherwise.
	loginsOf := func(machine uuid.UUID, as string) ([]string, bool) {
		t.Helper()
		r := f.call("GET", "/api/v1/machines/"+machine.String(), as, nil)
		f.expect(r, http.StatusOK, "detail as "+as)
		var detail struct {
			Sshd *struct {
				LoginAccounts *[]string `json:"loginAccounts"`
			} `json:"sshd"`
		}
		mustJSON(t, r.body, &detail)
		if detail.Sshd == nil || detail.Sshd.LoginAccounts == nil {
			return nil, false
		}
		return *detail.Sshd.LoginAccounts, true
	}

	if got, ok := loginsOf(gpu, "owner"); !ok || len(got) != 2 || got[0] != "alice" {
		t.Fatalf("owner of a personal machine sees %v (%v)", got, ok)
	}
	if got, ok := loginsOf(pve, "admin"); !ok || len(got) != 2 {
		t.Fatalf("lab administrator sees %v (%v)", got, ok)
	}
	// An administrator of someone else's personal machine is not a manager of it.
	if _, ok := loginsOf(gpu, "admin"); ok {
		t.Fatal("an administrator of a personal machine they do not own saw the login accounts")
	}
	// An older daemon reports no list: the owner gets null, which keeps the earlier sheet behavior.
	if _, err := f.st.Pool().Exec(t.Context(), `UPDATE machines SET sshd_status = $2::jsonb WHERE id = $1`, gpu,
		`{"listening":true,"hostKeys":true,"accounts":[]}`); err != nil {
		t.Fatal(err)
	}
	if _, ok := loginsOf(gpu, "owner"); ok {
		t.Fatal("a daemon without the list must report none")
	}
	// Lab members who hold no grant see no SSH details at all, so no list either.
	for _, member := range []string{"grantee", "member"} {
		if _, ok := loginsOf(pve, member); ok {
			t.Fatalf("%s saw the login accounts of a lab machine", member)
		}
	}
}
