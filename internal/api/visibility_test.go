package api_test

import (
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestVisibilityByRole covers owner, grantee, other member, administrator and lab listing (D3).
func TestVisibilityByRole(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	lab := f.enrollMachine("admin", "lab1", "LAB")

	// Owner sees the personal machine as its own, with details.
	r := f.call("GET", "/api/v1/machines", "owner", nil)
	f.expect(r, http.StatusOK, "owner list")
	if m := findMachine(t, r.body, "gpu1"); m == nil || m["mine"] != true {
		t.Fatalf("owner should see gpu1 as mine: %s", r.body)
	}

	// Another member does not see the personal machine, but sees the lab machine by name only.
	r = f.call("GET", "/api/v1/machines", "member", nil)
	f.expect(r, http.StatusOK, "member list")
	if findMachine(t, r.body, "gpu1") != nil {
		t.Fatalf("member must not see gpu1: %s", r.body)
	}
	labItem := findMachine(t, r.body, "lab1")
	if labItem == nil || labItem["mine"] != false || labItem["hostname"] != nil {
		t.Fatalf("member should see lab1 by name only: %v", labItem)
	}
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "member", nil)
	expectProblem(t, r, http.StatusNotFound, "not_found")
	r = f.call("GET", "/api/v1/machines/"+lab.String(), "member", nil)
	f.expect(r, http.StatusOK, "member lab detail")
	var detail map[string]any
	mustJSON(t, r.body, &detail)
	if grants, ok := detail["grants"].([]any); !ok || len(grants) != 0 {
		t.Fatalf("limited lab view must not expose grants: %s", r.body)
	}

	// Administrators list everything with scope=all, read-only, and have no implicit permissions.
	r = f.call("GET", "/api/v1/machines?scope=all", "admin", nil)
	f.expect(r, http.StatusOK, "admin scope=all")
	if findMachine(t, r.body, "gpu1") == nil || findMachine(t, r.body, "lab1") == nil {
		t.Fatalf("admin scope=all should list both machines: %s", r.body)
	}
	if m := findMachine(t, r.body, "gpu1"); m["permissions"] == nil || len(m["permissions"].([]any)) != 0 {
		t.Fatalf("admin must hold no implicit permissions: %v", m)
	}
	r = f.call("GET", "/api/v1/machines?scope=all", "member", nil)
	expectProblem(t, r, http.StatusForbidden, "admin_required")

	// Administrators may not upload policy for a personal machine they do not own.
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "admin", f.nextEnvelope(gpu, "owner"))
	expectProblem(t, r, http.StatusForbidden, "not_a_signer")
}

// TestGranteeSeesSharedMachine checks that a VIEW grant (by role) reveals details and only the
// caller's own grants.
func TestGranteeSeesSharedMachine(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.Grants = append(p.Grants, grantDoc(f.roleLab.String(), "role", ""))
	})
	f.expect(r, http.StatusCreated, "share with role")

	r = f.call("GET", "/api/v1/machines", "grantee", nil)
	f.expect(r, http.StatusOK, "grantee list")
	item := findMachine(t, r.body, "gpu1")
	if item == nil || item["mine"] != false {
		t.Fatalf("grantee should see the shared gpu1: %s", r.body)
	}
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "grantee", nil)
	f.expect(r, http.StatusOK, "grantee detail")
	var detail struct {
		Services []map[string]any `json:"services"`
		Grants   []map[string]any `json:"grants"`
	}
	mustJSON(t, r.body, &detail)
	if len(detail.Services) != 1 || detail.Services[0]["publicRoute"] != true {
		t.Fatalf("services with publicRoute expected: %s", r.body)
	}
	if len(detail.Grants) != 1 {
		t.Fatalf("grantee sees only own grants, got %d", len(detail.Grants))
	}

	// The other member still cannot see the machine.
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "member", nil)
	expectProblem(t, r, http.StatusNotFound, "not_found")
}

// TestGranteeCannotManage ensures grantees cannot delete, command or upload policy.
func TestGranteeCannotManage(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.Grants = append(p.Grants, grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub)))
	}), http.StatusCreated, "share")

	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands", "grantee", map[string]any{"kind": "restart"})
	expectProblem(t, r, http.StatusForbidden, "not_owner_or_admin")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/delete", "grantee", map[string]any{"confirmName": "gpu1"})
	expectProblem(t, r, http.StatusForbidden, "not_owner_or_admin")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "grantee", f.nextEnvelope(gpu, "owner"))
	expectProblem(t, r, http.StatusForbidden, "not_a_signer")
}
