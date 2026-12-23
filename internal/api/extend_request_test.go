package api_test

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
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
	r := f.ask(machine, int(ttl/time.Second), perms...)
	f.expect(r, http.StatusCreated, "request")
	var req struct {
		ID string `json:"id"`
	}
	mustJSON(f.t, r.body, &req)
	grantee := f.users["grantee"]
	end := policy.NewTimestamp(time.Now().Add(ttl - time.Second))
	id := uuid.NewString()
	r = f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "owner", map[string]any{"policy": f.buildApproval("owner", machine, func(p *policyDoc) {
		p.Grants = append(p.Grants, policy.Grant{
			ID:          id,
			Grantee:     policy.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)},
			Permissions: perms, SSHAccounts: []string{}, DeviceKey: policy.KeyIDFor(grantee.pub), ExpiresAt: &end,
		})
	})})
	f.expect(r, http.StatusOK, "approve")
	return id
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
	added := f.extend(gpu, time.Hour, "VIEW", "SSH")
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
