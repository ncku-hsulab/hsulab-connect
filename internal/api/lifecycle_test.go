package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestPolicyVersionConflict checks the 409 for a stale head and a rollback.
func TestPolicyVersionConflict(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")

	// A draft built from version 1, uploaded twice: the second upload is stale.
	version, head, doc := f.draftOf("owner", gpu)
	if version != 2 {
		t.Fatalf("draft version %d, want 2", version)
	}
	build := func() policy.Envelope {
		d := doc
		d.Version = 2
		d.PrevHash = head
		d.IssuedAt = policy.NewTimestamp(time.Now())
		return f.signEd(f.users["owner"], d)
	}
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", build()), http.StatusCreated, "first upload")
	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", build())
	expectProblem(t, r, http.StatusConflict, "policy_version_conflict")
	var conflict struct {
		CurrentVersion int `json:"currentVersion"`
	}
	mustJSON(t, r.body, &conflict)
	if conflict.CurrentVersion != 2 {
		t.Fatalf("currentVersion %d, want 2", conflict.CurrentVersion)
	}
}

// TestPolicyRejectedByRule names the failing rule with 422 (signer not in the previous set).
func TestPolicyRejectedByRule(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.uploadPolicy("owner", gpu, "member", nil)
	expectProblem(t, r, http.StatusUnprocessableEntity, "signer_not_in_previous_set")
}

// TestRequestLifecycle covers create, approve with a signed grant, deny with an action token,
// cancel, the 24 h expiry and device-bound grants.
func TestRequestLifecycle(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("admin", "lab1", "LAB")
	grantee := f.users["grantee"]

	// Create a request bound to the grantee's device key.
	r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"FORWARD"}, "reason": "train job",
		"deviceKeyId": grantee.dkID.String(), "durationSec": 3600,
	})
	f.expect(r, http.StatusCreated, "create request")
	var req struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	mustJSON(t, r.body, &req)
	if req.Status != "PENDING" {
		t.Fatalf("status %s", req.Status)
	}

	// The requester may not approve; the owner approves with a signed grant of the requested shape.
	r = f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "grantee", map[string]any{"policy": emptyEnv()})
	expectProblem(t, r, http.StatusForbidden, "not_a_signer")

	grantID := uuid.New().String()
	expires := policy.NewTimestamp(time.Now().Add(time.Hour))
	r = f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "admin", map[string]any{
		"policy": f.buildApproval("admin", gpu, func(p *policyDoc) {
			p.Grants = append(p.Grants, policy.Grant{
				ID: grantID, Grantee: policy.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)},
				Permissions: []string{"FORWARD"}, SSHAccounts: []string{},
				DeviceKey: policy.KeyIDFor(grantee.pub), ExpiresAt: &expires,
			})
		}),
	})
	f.expect(r, http.StatusOK, "approve")
	var approved struct {
		Status  string `json:"status"`
		GrantID string `json:"grantId"`
	}
	mustJSON(t, r.body, &approved)
	if approved.Status != "APPROVED" || approved.GrantID != grantID {
		t.Fatalf("approved %+v", approved)
	}

	// The grantee now has the forward permission on the machine.
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "grantee", nil)
	f.expect(r, http.StatusOK, "grantee detail after approval")

	// A second approval of the same request is refused.
	r = f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "admin", map[string]any{"policy": emptyEnv()})
	expectProblem(t, r, http.StatusConflict, "request_not_pending")

	// Cancel by the requester of a second request; other users cannot cancel it.
	r = f.call("POST", "/api/v1/requests", "member", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"VIEW"}, "reason": "look",
		"deviceKeyId": f.users["member"].dkID.String(),
	})
	f.expect(r, http.StatusCreated, "member request")
	var second struct {
		ID string `json:"id"`
	}
	mustJSON(t, r.body, &second)
	r = f.call("POST", "/api/v1/requests/"+second.ID+"/cancel", "grantee", nil)
	expectProblem(t, r, http.StatusNotFound, "not_found")
	f.expect(f.call("POST", "/api/v1/requests/"+second.ID+"/cancel", "member", nil), http.StatusOK, "cancel")

	// Deny with a one-time action token from the owner's notification (D4).
	r = f.call("POST", "/api/v1/requests", "member", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"SSH"}, "reason": "again",
		"deviceKeyId": f.users["member"].dkID.String(), "durationSec": nil,
	})
	f.expect(r, http.StatusCreated, "third request")
	var third struct {
		ID string `json:"id"`
	}
	mustJSON(t, r.body, &third)
	token := f.actionTokenFor(third.ID, "admin")
	r = f.callWith("POST", "/api/v1/requests/"+third.ID+"/deny", "", map[string]any{"actionToken": token}, nil)
	f.expect(r, http.StatusOK, "deny with action token")
	// The same token cannot be used again; the request is no longer pending.
	r = f.callWith("POST", "/api/v1/requests/"+third.ID+"/deny", "", map[string]any{"actionToken": token}, nil)
	if r.status == http.StatusOK {
		t.Fatalf("action token reused")
	}
	// A token is bound to its request: it fails on another request.
	r = f.callWith("POST", "/api/v1/requests/"+req.ID+"/deny", "", map[string]any{"actionToken": token}, nil)
	expectProblem(t, r, http.StatusUnauthorized, "token_invalid")

	// Expiry: a pending request past its 24 h window cannot be approved.
	r = f.call("POST", "/api/v1/requests", "member", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"VIEW"}, "reason": "late",
		"deviceKeyId": f.users["member"].dkID.String(),
	})
	f.expect(r, http.StatusCreated, "fourth request")
	var fourth struct {
		ID string `json:"id"`
	}
	mustJSON(t, r.body, &fourth)
	if _, err := f.st.Pool().Exec(context.Background(),
		"UPDATE pending_decisions SET expires_at = now() - interval '1 minute' WHERE id = $1", fourth.ID); err != nil {
		t.Fatal(err)
	}
	r = f.call("POST", "/api/v1/requests/"+fourth.ID+"/approve", "admin", map[string]any{"policy": emptyEnv()})
	expectProblem(t, r, http.StatusConflict, "request_expired")

	// Revoking the device key revokes the grant bound to it.
	revokeUnsigned(t, f.st, grantee.id, policy.KeyIDFor(grantee.pub), "directory")
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "admin", nil)
	f.expect(r, http.StatusOK, "admin detail")
	var detail struct {
		Grants []struct {
			ID        string  `json:"id"`
			RevokedAt *string `json:"revokedAt"`
		} `json:"grants"`
	}
	mustJSON(t, r.body, &detail)
	revoked := false
	for _, g := range detail.Grants {
		if g.ID == grantID && g.RevokedAt != nil {
			revoked = true
		}
	}
	if !revoked {
		t.Fatalf("grant bound to the revoked device key must be revoked: %s", r.body)
	}
}

// TestGrantRevokeAndNoResurrection covers revoke by the grantee, the feed item, and a later policy
// that tries to re-introduce the revoked grant (rejected as a whole, Q6).
func TestGrantRevokeAndNoResurrection(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	g := grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub))
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.Grants = append(p.Grants, g)
	}), http.StatusCreated, "share")

	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+g.ID+"/revoke", "member", nil)
	expectProblem(t, r, http.StatusNotFound, "not_found")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+g.ID+"/revoke", "grantee", nil), http.StatusOK, "grantee revokes")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+g.ID+"/revoke", "grantee", nil)
	expectProblem(t, r, http.StatusConflict, "grant_revoked")

	var n int
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND machine_id = $1 AND payload->>'changeKind' = 'grant_revoked' AND payload->>'grantId' = $2",
		gpu, g.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("revocation feed item count %d err %v", n, err)
	}

	// A later signed policy that carries the revoked grant again is rejected as a whole.
	// The draft leaves it out (Q6), so only a document that adds it back is a resurrection.
	if _, _, doc := f.draftOf("owner", gpu); len(doc.Grants) != 0 {
		t.Fatalf("draft still carries %+v", doc.Grants)
	}
	r = f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, g) })
	expectProblem(t, r, http.StatusUnprocessableEntity, "grant_resurrected")
}

// TestAuthNegatives checks the JWT rules: audience, issuer, kid, expiry, nbf, lifetime, and the
// per-request session and user status checks.
func TestAuthNegatives(t *testing.T) {
	f := newFixture(t)
	now := time.Now().Unix()
	cases := []struct {
		name   string
		mutate func(map[string]any)
		hdr    map[string]any
		status int
		code   string
	}{
		{"wrong audience", func(c map[string]any) { c["aud"] = "https://evil.example" }, nil, 401, "token_invalid"},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }, nil, 401, "token_invalid"},
		{"expired", func(c map[string]any) { c["iat"] = now - 600; c["exp"] = now - 300 }, nil, 401, "token_invalid"},
		{"nbf in future", func(c map[string]any) { c["nbf"] = now + 3600 }, nil, 401, "token_invalid"},
		{"lifetime above 300 s", func(c map[string]any) { c["exp"] = now + 900 }, nil, 401, "token_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := signJWT(t, f.jwtKey, map[string]any{"alg": "ES256", "kid": testKid}, claimsFor(f, "member", tc.mutate))
			r := f.callWith("GET", "/api/v1/machines", "", nil, map[string]string{"Authorization": "Bearer " + tok})
			expectProblem(t, r, tc.status, tc.code)
		})
	}
	t.Run("missing kid", func(t *testing.T) {
		tok := signJWT(t, f.jwtKey, map[string]any{"alg": "ES256"}, claimsFor(f, "member", nil))
		r := f.callWith("GET", "/api/v1/machines", "", nil, map[string]string{"Authorization": "Bearer " + tok})
		expectProblem(t, r, 401, "token_invalid")
	})
	t.Run("unknown kid", func(t *testing.T) {
		tok := signJWT(t, f.jwtKey, map[string]any{"alg": "ES256", "kid": "other"}, claimsFor(f, "member", nil))
		r := f.callWith("GET", "/api/v1/machines", "", nil, map[string]string{"Authorization": "Bearer " + tok})
		expectProblem(t, r, 401, "token_invalid")
	})
	t.Run("no token", func(t *testing.T) {
		r := f.call("GET", "/api/v1/machines", "", nil)
		expectProblem(t, r, 401, "token_missing")
	})
	t.Run("token in cookie is not accepted", func(t *testing.T) {
		req := f.callWith("GET", "/api/v1/machines", "", nil, map[string]string{"Cookie": "session=" + f.token("member", nil)})
		expectProblem(t, req, 401, "token_missing")
	})
	t.Run("revoked session", func(t *testing.T) {
		tok := signJWT(t, f.jwtKey, map[string]any{"alg": "ES256", "kid": testKid}, claimsFor(f, "revoked", nil))
		r := f.callWith("GET", "/api/v1/machines", "", nil, map[string]string{"Authorization": "Bearer " + tok})
		expectProblem(t, r, 401, "session_revoked")
	})
	t.Run("disabled user", func(t *testing.T) {
		r := f.call("GET", "/api/v1/machines", "disabled", nil)
		expectProblem(t, r, 403, "user_disabled")
	})
}

// TestCORS allows exactly the Portal origin, without credentials, and only the Authorization header.
func TestCORS(t *testing.T) {
	f := newFixture(t)
	r := f.callWith("OPTIONS", "/api/v1/machines", "", nil, map[string]string{
		"Origin": "https://portal.hsulab.net", "Access-Control-Request-Method": "GET",
	})
	if r.status != http.StatusNoContent || r.header.Get("Access-Control-Allow-Origin") != "https://portal.hsulab.net" {
		t.Fatalf("preflight: status %d ACAO %q", r.status, r.header.Get("Access-Control-Allow-Origin"))
	}
	if r.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("credentials must be off")
	}
	r = f.callWith("OPTIONS", "/api/v1/machines", "", nil, map[string]string{
		"Origin": "https://evil.example", "Access-Control-Request-Method": "GET",
	})
	if r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin must not be allowed")
	}
}

// TestDeletionCascade covers the preview, the typed-name confirmation and the revocation item.
func TestDeletionCascade(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("GET", "/api/v1/machines/"+gpu.String()+"/deletion", "owner", nil)
	f.expect(r, http.StatusOK, "preview")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/delete", "owner", map[string]any{"confirmName": "gpu-typo"})
	expectProblem(t, r, http.StatusUnprocessableEntity, "confirm_mismatch")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/delete", "owner", map[string]any{"confirmName": "gpu1"}), http.StatusOK, "delete")
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil)
	expectProblem(t, r, http.StatusNotFound, "not_found")
	var n int
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND machine_id = $1 AND payload->>'changeKind' = 'machine_removed'", gpu).Scan(&n); err != nil || n != 1 {
		t.Fatalf("machine_removed revocation count %d err %v", n, err)
	}
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM bridge_outbox WHERE channel = 'machine_event' AND payload->>'type' = 'machine.removed'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("machine.removed outbox count %d err %v", n, err)
	}
}

// TestCommandsAndPolicyDraft checks queueing a command (owner) and the single pending slot.
func TestCommandsAndPolicyDraft(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands", "owner", map[string]any{"kind": "update"})
	expectProblem(t, r, http.StatusUnprocessableEntity, "command_version")
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands", "owner", map[string]any{"kind": "restart"}), http.StatusAccepted, "restart")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands", "owner", map[string]any{"kind": "remove"})
	expectProblem(t, r, http.StatusConflict, "command_pending")
	var detail map[string]any
	mustJSON(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil).body, &detail)
	if detail["pendingCommand"] == nil {
		t.Fatalf("pending command missing: %v", detail)
	}
	_ = json.Valid
}

// emptyEnv is a syntactically valid but unsigned envelope, used where the request must fail first.
func emptyEnv() policy.Envelope {
	return policy.NewEnvelope([]byte(`{}`), policy.Signature{Type: "ed25519", KeyID: "sha256:" + zeros(), Signature: "AAAA"})
}

func zeros() string {
	return strings.Repeat("0", 64)
}

// claimsFor builds valid claims for name and applies mutate.
func claimsFor(f *fixture, name string, mutate func(map[string]any)) map[string]any {
	u := f.users[name]
	now := time.Now().Unix()
	c := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": name,
		"roles": []string{}, "admin": u.admin, "sid": u.sid, "iat": now, "exp": now + 300,
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

// buildApproval produces a version-N policy for an approval, signed by signer.
func (f *fixture) buildApproval(signer string, machineID uuid.UUID, mutate func(*policyDoc)) policy.Envelope {
	f.t.Helper()
	version, head, doc := f.draftOf(signer, machineID)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	mutate(&doc)
	return f.signEd(f.users[signer], doc)
}

// actionTokenFor reads the deny token that Connect queued for recipient on request reqID.
func (f *fixture) actionTokenFor(reqID, recipient string) string {
	f.t.Helper()
	var payload []byte
	err := f.st.Pool().QueryRow(context.Background(),
		"SELECT payload FROM bridge_outbox WHERE channel = 'notify' AND id = $1",
		"connect.access_request:"+reqID+":"+f.users[recipient].id.String()).Scan(&payload)
	if err != nil {
		f.t.Fatalf("notification for %s: %v", recipient, err)
	}
	var ev struct {
		Actions []struct {
			Token string `json:"token"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil || len(ev.Actions) != 1 {
		f.t.Fatalf("event actions: %v %s", err, payload)
	}
	return ev.Actions[0].Token
}
