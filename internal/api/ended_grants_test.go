package api_test

import (
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/api/gen"
	"github.com/ncku-hsulab/hsulab-connect/internal/retention"
)

// meshDraftOf reads the next Mesh policy of a machine, with a fresh salt.
func (f *fixture) meshDraftOf(name string, machine uuid.UUID) docs.Policy {
	f.t.Helper()
	r := f.call(http.MethodGet, "/api/v1/machines/"+machine.String()+"/policy/draft?format=mesh", name, nil)
	f.expect(r, http.StatusOK, "mesh policy draft")
	var d gen.PolicyDraft
	mustJSON(f.t, r.body, &d)
	raw, err := policy.DecodeBase64URL(d.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	var doc docs.Policy
	mustJSON(f.t, raw, &doc)
	prepareMeshDraft(f.t, &doc)
	return doc
}

func (f *fixture) uploadMesh(name string, machine uuid.UUID, doc docs.Policy) response {
	f.t.Helper()
	commitment, raw := meshSigningInput(f.t, doc)
	env := f.signEd(f.users[name], commitment)
	env.Payload = policy.EncodeBase64URL(raw)
	return f.call(http.MethodPost, "/api/v1/machines/"+machine.String()+"/policy", name, env)
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.st.Pool().Exec(f.t.Context(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

// sweep runs the hourly retention and reports whether the grant still has its row.
func (f *fixture) sweep(grant string) bool {
	f.t.Helper()
	if err := retention.New(f.st, slog.Default(), nil).Sweep(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	var kept bool
	if err := f.st.Pool().QueryRow(f.t.Context(), "SELECT EXISTS (SELECT 1 FROM machine_grants WHERE id = $1)", grant).Scan(&kept); err != nil {
		f.t.Fatal(err)
	}
	return kept
}

func namesMachineGrant(doc policy.MachinePolicy, id string) bool {
	return slices.ContainsFunc(doc.Grants, func(g policy.Grant) bool { return g.ID == id })
}

func namesMeshGrant(doc docs.Policy, id string) bool {
	return slices.ContainsFunc(doc.Grants, func(g docs.Grant) bool { return g.ID == id })
}

// TestEndedGrantStaysOnRecord (PROTOCOL.md 12.30): a stopped share keeps its row while the latest signed policy of
// either kind names it, and its ID is refused in both kinds for good, with or without the row.
func TestEndedGrantStaysOnRecord(t *testing.T) {
	f := newFixture(t)
	m := f.enrollMachine("owner", "gpu1", "PERSONAL")
	stopped := f.share(m, 0, "VIEW", "FORWARD")
	mesh := f.meshDraftOf("owner", m)
	if !namesMeshGrant(mesh, stopped) {
		t.Fatal("the share did not move to the Mesh policy under its own ID")
	}
	shared := mesh.Grants[slices.IndexFunc(mesh.Grants, func(g docs.Grant) bool { return g.ID == stopped })]
	f.expect(f.uploadMesh("owner", m, mesh), http.StatusCreated, "mesh genesis")
	_, _, before := f.draftOf("owner", m)
	signed := before.Grants[slices.IndexFunc(before.Grants, func(g policy.Grant) bool { return g.ID == stopped })]

	f.expect(f.call("POST", "/api/v1/machines/"+m.String()+"/grants/"+stopped+"/revoke", "owner", nil), http.StatusOK, "stop")
	f.exec("UPDATE machine_grants SET revoked_at = now() - interval '40 days' WHERE id = $1", stopped)
	if !f.sweep(stopped) {
		t.Fatal("retention dropped a stopped grant that both signed policies name")
	}
	f.expect(f.uploadPolicy("owner", m, "owner", nil), http.StatusCreated, "machine policy without the share")
	if !f.sweep(stopped) {
		t.Fatal("retention dropped a stopped grant that the Mesh policy names")
	}
	next := f.meshDraftOf("owner", m)
	if namesMeshGrant(next, stopped) {
		t.Fatal("the Mesh draft names a stopped grant")
	}
	f.expect(f.uploadMesh("owner", m, next), http.StatusCreated, "Mesh policy without the share")
	if f.sweep(stopped) {
		t.Fatal("a stopped grant that no signed policy names outlived the retention")
	}

	// The row is gone. The ID still is not signable.
	expectProblem(t, f.uploadPolicy("owner", m, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, signed) }),
		http.StatusUnprocessableEntity, "grant_resurrected")
	again := f.meshDraftOf("owner", m)
	again.Grants = append(again.Grants, shared)
	expectProblem(t, f.uploadMesh("owner", m, again), http.StatusUnprocessableEntity, "grant_revoked")
}

// TestEndedGrantWithoutRow: rows an earlier release already dropped are covered too. The drafts leave the grant out, and
// a client that signs it from the old documents is refused, for a revoked and for an expired grant.
func TestEndedGrantWithoutRow(t *testing.T) {
	for _, ends := range []string{accesschange.KindGrantRevoked, accesschange.KindGrantExpired} {
		t.Run(ends, func(t *testing.T) {
			f := newFixture(t)
			m := f.enrollMachine("owner", "gpu1", "PERSONAL")
			id := f.share(m, 0, "VIEW", "FORWARD")
			kept := f.share(m, 0, "VIEW")
			mesh := f.meshDraftOf("owner", m)
			f.expect(f.uploadMesh("owner", m, mesh), http.StatusCreated, "mesh genesis")
			_, _, old := f.draftOf("owner", m)
			if ends == accesschange.KindGrantRevoked {
				f.expect(f.call("POST", "/api/v1/machines/"+m.String()+"/grants/"+id+"/revoke", "owner", nil), http.StatusOK, "stop")
			} else {
				f.exec("UPDATE machine_grants SET expires_at = now() - interval '1 minute' WHERE id = $1", id)
				if n, err := accesschange.ExpireGrants(t.Context(), f.st.Queries(), time.Now()); err != nil || n != 1 {
					t.Fatal(n, err)
				}
			}
			f.exec("DELETE FROM machine_grants WHERE id = $1", id)

			if _, _, doc := f.draftOf("owner", m); namesMachineGrant(doc, id) || !namesMachineGrant(doc, kept) {
				t.Fatalf("draft grants: %+v", doc.Grants)
			}
			next := f.meshDraftOf("owner", m)
			if namesMeshGrant(next, id) || !namesMeshGrant(next, kept) {
				t.Fatalf("Mesh draft grants: %+v", next.Grants)
			}
			expectProblem(t, f.uploadPolicy("owner", m, "owner", func(p *policyDoc) { p.Grants = old.Grants }),
				http.StatusUnprocessableEntity, "grant_resurrected")
			next.Grants = mesh.Grants
			expectProblem(t, f.uploadMesh("owner", m, next), http.StatusUnprocessableEntity, "grant_revoked")
		})
	}
}

// TestExpiredGrantIsNotRenewed: a grant ends at its expiry, not when the expiry job records it. Until the job runs, a new
// version may not give the same ID a later end, or the job would find nothing to record.
func TestExpiredGrantIsNotRenewed(t *testing.T) {
	f := newFixture(t)
	m := f.enrollMachine("owner", "gpu1", "PERSONAL")
	id := f.share(m, time.Hour, "VIEW", "FORWARD")
	mesh := f.meshDraftOf("owner", m)
	f.expect(f.uploadMesh("owner", m, mesh), http.StatusCreated, "mesh genesis")
	_, _, old := f.draftOf("owner", m)
	f.exec("UPDATE machine_grants SET expires_at = now() - interval '10 seconds' WHERE id = $1", id)

	later := policy.NewTimestamp(time.Now().Add(24 * time.Hour))
	renewed := old.Grants[slices.IndexFunc(old.Grants, func(g policy.Grant) bool { return g.ID == id })]
	renewed.ExpiresAt = &later
	expectProblem(t, f.uploadPolicy("owner", m, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, renewed) }),
		http.StatusUnprocessableEntity, "grant_resurrected")
	next := f.meshDraftOf("owner", m)
	if namesMeshGrant(next, id) {
		t.Fatalf("the Mesh draft names an expired grant: %+v", next.Grants)
	}
	next.Grants = mesh.Grants
	expectProblem(t, f.uploadMesh("owner", m, next), http.StatusUnprocessableEntity, "grant_revoked")
}
