package api_test

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// sharedView is the part of a machine detail the extension tests read.
type sharedView struct {
	GrantID          string     `json:"grantId"`
	MyGrantExpiresAt *time.Time `json:"myGrantExpiresAt"`
	Permissions      []string   `json:"permissions"`
	Grants           []struct {
		ID        string     `json:"id"`
		RevokedAt *time.Time `json:"revokedAt"`
	} `json:"grants"`
}

func (v sharedView) active() []string {
	var out []string
	for _, g := range v.Grants {
		if g.RevokedAt == nil {
			out = append(out, g.ID)
		}
	}
	return out
}

func (f *fixture) sharedAs(name string, machine uuid.UUID) sharedView {
	f.t.Helper()
	r := f.call("GET", "/api/v1/machines/"+machine.String(), name, nil)
	f.expect(r, http.StatusOK, "machine detail as "+name)
	var v sharedView
	mustJSON(f.t, r.body, &v)
	return v
}

// share signs a grant for grantee that works on every device. ttl 0 is permanent.
func (f *fixture) share(machine uuid.UUID, ttl time.Duration, perms ...string) string {
	f.t.Helper()
	g := grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub), perms...)
	if ttl > 0 {
		end := policy.NewTimestamp(time.Now().Add(ttl))
		g.ExpiresAt = &end
	}
	f.expect(f.uploadPolicy("owner", machine, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, g) }), http.StatusCreated, "share")
	return g.ID
}

func (f *fixture) ask(machine uuid.UUID, durationSec any, perms ...string) response {
	f.t.Helper()
	return f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": machine.String(), "permissions": perms, "reason": "still training",
		"deviceKeyId": f.users["grantee"].dkID.String(), "durationSec": durationSec,
	})
}

// extend asks for perms for ttl and approves it. It returns the new grant's ID.
func (f *fixture) extend(machine uuid.UUID, ttl time.Duration, perms ...string) string {
	f.t.Helper()
	id, approve := f.approval(machine, ttl, ttl, nil, perms...)
	f.expect(approve(), http.StatusOK, "approve")
	return id
}

// approval asks for perms for asked and signs an approval for granted. approve uploads it.
func (f *fixture) approval(machine uuid.UUID, asked, granted time.Duration, accounts []string, perms ...string) (id string, approve func() response) {
	f.t.Helper()
	r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": machine.String(), "permissions": perms, "sshAccounts": accounts, "reason": "still training",
		"deviceKeyId": f.users["grantee"].dkID.String(), "durationSec": int(asked / time.Second),
	})
	f.expect(r, http.StatusCreated, "request")
	var req struct {
		ID string `json:"id"`
	}
	mustJSON(f.t, r.body, &req)
	grantee := f.users["grantee"]
	// SSH is answered by a share, everything else by a grant for the requesting device (12.32).
	device := policy.KeyIDFor(grantee.pub)
	if slices.Contains(perms, "SSH") {
		device = ""
	}
	end := policy.NewTimestamp(time.Now().Add(granted - time.Second))
	id = uuid.NewString()
	env := f.buildApproval("owner", machine, func(p *policyDoc) {
		p.Grants = append(p.Grants, policy.Grant{
			ID:          id,
			Grantee:     policy.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)},
			Permissions: perms, SSHAccounts: append([]string{}, accounts...), DeviceKey: device, ExpiresAt: &end,
		})
	})
	return id, func() response {
		return f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "owner", map[string]any{"policy": env})
	}
}

func endsIn(t *testing.T, at *time.Time, want time.Duration) {
	t.Helper()
	if at == nil || (time.Until(*at)-want).Abs() > time.Minute {
		t.Fatalf("access ends at %v, want in about %s", at, want)
	}
}

// TestRequestLaterEnd (PROTOCOL.md 12.29): a held permission may be requested only for longer. The request changes
// nothing; the approval makes the later end count, the lists show each grant once, and one revocation ends it all.
func TestRequestLaterEnd(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	shared := f.share(gpu, 2*time.Hour, "VIEW", "FORWARD")

	expectProblem(t, f.ask(gpu, 3600, "FORWARD"), http.StatusConflict, "already_granted")
	expectProblem(t, f.ask(gpu, 3600, "VIEW", "FORWARD"), http.StatusConflict, "already_granted")

	r := f.ask(gpu, nil, "VIEW", "FORWARD")
	f.expect(r, http.StatusCreated, "a timed grant may become permanent")
	var pending struct {
		ID string `json:"id"`
	}
	mustJSON(t, r.body, &pending)
	endsIn(t, f.sharedAs("grantee", gpu).MyGrantExpiresAt, 2*time.Hour)
	f.expect(f.call("POST", "/api/v1/requests/"+pending.ID+"/cancel", "grantee", nil), http.StatusOK, "cancel")

	first := f.extend(gpu, 24*time.Hour, "VIEW", "FORWARD")
	v := f.sharedAs("grantee", gpu)
	endsIn(t, v.MyGrantExpiresAt, 24*time.Hour)
	// The older grant still opens the person's other devices, so it is the one clients name and it stays listed.
	if v.GrantID != shared || !slices.Equal(v.active(), []string{shared, first}) {
		t.Fatalf("grantId %s, listed %v", v.GrantID, v.active())
	}
	expectProblem(t, f.ask(gpu, 12*3600, "FORWARD"), http.StatusConflict, "already_granted")

	// A second extension on the same device contains the first, which is no longer listed.
	second := f.extend(gpu, 48*time.Hour, "VIEW", "FORWARD")
	if v = f.sharedAs("owner", gpu); !slices.Equal(v.active(), []string{shared, second}) {
		t.Fatalf("listed %v, want %s and %s", v.active(), shared, second)
	}

	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+second+"/revoke", "owner", nil), http.StatusOK, "revoke")
	if v = f.sharedAs("owner", gpu); len(v.active()) != 0 {
		t.Fatalf("still active: %v", v.active())
	}
	expectProblem(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "grantee", nil), http.StatusNotFound, "not_found")
	var n int
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND machine_id = $1 AND payload->>'changeKind' = 'grant_revoked'", gpu).Scan(&n); err != nil || n != 3 {
		t.Fatalf("revocations on the feed %d (%v), want 3", n, err)
	}
	// The draft leaves the revoked grants out, so the owner can share again.
	f.share(gpu, time.Hour, "VIEW")
}

// TestRevokeSharedGrantEndsItsExtension: stopping the original share leaves no extension behind, and leaves alone a
// grant that only adds to a longer one.
func TestRevokeSharedGrantEndsItsExtension(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	shared := f.share(gpu, 2*time.Hour, "VIEW", "FORWARD")
	f.extend(gpu, 24*time.Hour, "FORWARD")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+shared+"/revoke", "owner", nil), http.StatusOK, "revoke")
	if v := f.sharedAs("owner", gpu); len(v.active()) != 0 {
		t.Fatalf("still active: %v", v.active())
	}

	permanent := f.share(gpu, 0, "VIEW", "FORWARD")
	expectProblem(t, f.ask(gpu, nil, "FORWARD"), http.StatusConflict, "already_granted")
	expectProblem(t, f.ask(gpu, 366*24*3600, "VIEW", "FORWARD"), http.StatusConflict, "already_granted")
	// A new permission is accepted however short, next to one that is held permanently.
	added, approve := f.approval(gpu, time.Hour, time.Hour, []string{"alice"}, "VIEW", "SSH")
	f.expect(approve(), http.StatusOK, "approve SSH")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+added+"/revoke", "owner", nil), http.StatusOK, "revoke SSH")
	if v := f.sharedAs("owner", gpu); !slices.Equal(v.active(), []string{permanent}) {
		t.Fatalf("listed %v, want the permanent share", v.active())
	}
}

// TestOlderGrantExpiresUnderExtension: when the older grant's time passes, the extension carries on, the draft leaves
// the expired grant out, and signing the next version does not turn its expiry into a revocation.
func TestOlderGrantExpiresUnderExtension(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	shared := f.share(gpu, 2*time.Hour, "VIEW", "FORWARD")
	extended := f.extend(gpu, 24*time.Hour, "VIEW", "FORWARD")
	if _, err := f.st.Pool().Exec(context.Background(),
		"UPDATE machine_grants SET expires_at = now() - interval '10 minutes' WHERE id = $1", shared); err != nil {
		t.Fatal(err)
	}
	v := f.sharedAs("grantee", gpu)
	if v.GrantID != extended {
		t.Fatalf("grantId %s, want the extension %s", v.GrantID, extended)
	}
	endsIn(t, v.MyGrantExpiresAt, 24*time.Hour)
	_, _, doc := f.draftOf("owner", gpu)
	if len(doc.Grants) != 1 || doc.Grants[0].ID != extended {
		t.Fatalf("draft grants %+v", doc.Grants)
	}
	f.expect(f.uploadPolicy("owner", gpu, "owner", nil), http.StatusCreated, "next version")
	var revoked bool
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT revoked_at IS NOT NULL FROM machine_grants WHERE id = $1", shared).Scan(&revoked); err != nil || revoked {
		t.Fatalf("expired grant revoked %v (%v)", revoked, err)
	}
}

// TestShortenedApproval: an approval for less than the person has adds nothing. It is not listed, moves no end, and ends
// with the grant it is behind.
func TestShortenedApproval(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	shared := f.share(gpu, 2*time.Hour, "VIEW", "FORWARD")
	short, approve := f.approval(gpu, 24*time.Hour, time.Hour, nil, "VIEW", "FORWARD")
	f.expect(approve(), http.StatusOK, "approve for less")
	v := f.sharedAs("grantee", gpu)
	endsIn(t, v.MyGrantExpiresAt, 2*time.Hour)
	if !slices.Equal(v.active(), []string{shared}) {
		t.Fatalf("listed %v, want only %s", v.active(), shared)
	}
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+shared+"/revoke", "owner", nil), http.StatusOK, "revoke")
	if v = f.sharedAs("owner", gpu); len(v.active()) != 0 {
		t.Fatalf("still active: %v (shortened %s)", v.active(), short)
	}
}

// TestRevokeDuringApproval: a revocation that commits while an approval is on its way refuses the approval, so the
// extension does not survive the revocation.
func TestRevokeDuringApproval(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	shared := f.share(gpu, 2*time.Hour, "VIEW", "FORWARD")
	_, approve := f.approval(gpu, 24*time.Hour, 24*time.Hour, nil, "VIEW", "FORWARD")
	ctx := context.Background()
	tx, err := f.st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// What revokeGrant does, held open.
	for _, sql := range []string{
		"SELECT id FROM machines WHERE id = '" + gpu.String() + "' FOR NO KEY UPDATE",
		"UPDATE machine_grants SET revoked_at = now(), revoked_by_id = '" + f.users["owner"].id.String() + "' WHERE id = '" + shared + "'",
	} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan response, 1)
	go func() { done <- approve() }()
	for waiting := 0; waiting == 0; time.Sleep(20 * time.Millisecond) {
		select {
		case r := <-done:
			t.Fatalf("the approval did not wait for the revocation: %d %s", r.status, r.body)
		default:
		}
		if err := f.st.Pool().QueryRow(ctx,
			"SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, <-done, http.StatusUnprocessableEntity, "grant_resurrected")
	if v := f.sharedAs("owner", gpu); len(v.active()) != 0 {
		t.Fatalf("still active: %v", v.active())
	}
}

// TestExtendedSSHCertificate: a certificate ends with the grant it names, so a client never holds one its machine
// refuses, and after the extension it names the grant that lasts. The extension takes no account away.
func TestExtendedSSHCertificate(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	grantee := policy.Grantee{Type: "user", ID: f.users["grantee"].id.String(), ChainRootKeyID: policy.KeyIDFor(f.users["grantee"].pub)}
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.Enabled, p.SSH.PortalCert = true, true
		p.SSH.AccountMap = []policy.AccountMap{{Grantee: grantee, Accounts: []string{"alice", "bob"}}}
	}), http.StatusCreated, "portal certificates")
	shared := f.share(gpu, 20*time.Minute, "VIEW", "SSH")
	certificate := func(account, grant string, left time.Duration) {
		t.Helper()
		r := f.call("POST", "/api/v1/ssh/certificates", "grantee", map[string]any{
			"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["grantee"].dkID.String(), "account": account,
		})
		f.expect(r, http.StatusOK, "certificate for "+account)
		var cert struct {
			KeyID       string    `json:"keyId"`
			ValidBefore time.Time `json:"validBefore"`
		}
		mustJSON(t, r.body, &cert)
		if want := grantee.ID + ":" + grant + ":" + policy.KeyIDFor(f.users["grantee"].pub); cert.KeyID != want {
			t.Fatalf("%s: key ID %s, want %s", account, cert.KeyID, want)
		}
		endsIn(t, &cert.ValidBefore, left)
	}
	certificate("alice", shared, 20*time.Minute)
	extended, approve := f.approval(gpu, 24*time.Hour, 24*time.Hour, []string{"alice"}, "VIEW", "SSH")
	f.expect(approve(), http.StatusOK, "approve")
	certificate("alice", extended, sshca.CertLifetime)
	certificate("bob", shared, 20*time.Minute)
}
