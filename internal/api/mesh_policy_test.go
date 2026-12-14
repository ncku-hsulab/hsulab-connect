package api_test

import (
	"bytes"
	"crypto/rand"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api/gen"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
)

func prepareMeshDraft(t *testing.T, doc *docs.Policy) {
	t.Helper()
	if doc.Salt != "" {
		t.Fatal("server reused a policy salt")
	}
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		t.Fatal(err)
	}
	doc.Salt = policy.EncodeBase64URL(salt[:])
}

func meshSigningInput(t *testing.T, doc docs.Policy) (docs.Commitment, []byte) {
	t.Helper()
	commitment, err := docs.CommitmentFor(doc)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return commitment, raw
}

func TestMeshPolicyDraftAndOwnerView(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	q := f.st.Queries()
	path := func(id uuid.UUID) string { return "/api/v1/machines/" + id.String() + "/policy" }
	draft := func(id uuid.UUID, user string) docs.Policy {
		t.Helper()
		r := f.call(http.MethodGet, path(id)+"/draft?format=mesh", user, nil)
		f.expect(r, http.StatusOK, "mesh policy draft")
		var d gen.PolicyDraft
		mustJSON(t, r.body, &d)
		raw, err := policy.DecodeBase64URL(d.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var doc docs.Policy
		mustJSON(t, raw, &doc)
		canonical, err := jcs.Marshal(doc)
		if err != nil || !bytes.Equal(raw, canonical) || d.Challenge != policy.HashBase64URL(raw) {
			t.Fatal("invalid mesh signing payload or challenge", err)
		}
		if d.MachineId != id || doc.Machine != id.String() || doc.Type != docs.PolicyType || d.Version != int(doc.Version) || d.PrevHash != doc.PrevHash {
			t.Fatal("draft metadata disagrees with signed document")
		}
		m, err := q.GetMachine(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		n, err := q.GetMeshHost(ctx, uuid.NullUUID{UUID: id, Valid: true})
		if err != nil {
			t.Fatal(err)
		}
		lease, err := ipam.FromHost(n)
		if err != nil {
			t.Fatal(err)
		}
		want := docs.Enrollment{KeyID: policy.KeyIDFor(m.PublicKey), Name: m.Name, Owner: f.users[user].id.String(), Kind: "PERSONAL", Address: lease.IPv4}
		if doc.Enrollment == nil || *doc.Enrollment != want {
			t.Fatal("draft did not bind the enrolled machine, identity and permanent lease")
		}
		prepareMeshDraft(t, &doc)
		return doc
	}
	post := func(id uuid.UUID, user string, doc docs.Policy) response {
		t.Helper()
		commitment, raw := meshSigningInput(t, doc)
		env := f.signEd(f.users[user], commitment)
		env.Payload = policy.EncodeBase64URL(raw)
		return f.call(http.MethodPost, path(id), user, env)
	}
	checkView := func(id uuid.UUID, want map[uuid.UUID]int64) {
		t.Helper()
		rows, err := q.MeshOwnerView(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		versions := map[uuid.UUID]int64{}
		for _, row := range rows {
			if row.Version != versions[row.ID]+1 || len(row.Genesis) == 0 || len(row.Envelope) == 0 || len(row.PublicKey) == 0 {
				t.Fatal("missing or unordered machine history in owner view")
			}
			versions[row.ID] = row.Version
		}
		if !maps.Equal(versions, want) {
			t.Fatalf("mesh view %v, want %v", versions, want)
		}
	}

	a := f.enrollMachine("owner", "mesh-laptop", "PERSONAL")
	b := f.enrollCLI("owner", "mesh-desktop")
	other := f.enrollMachine("member", "mesh-unrelated", "PERSONAL")
	first := draft(a, "owner")
	if first.Version != 1 || first.PrevHash != "" || len(first.Grants) != 2 {
		t.Fatal("expected personal access and the existing public HTTP service")
	}
	g := first.Grants[0]
	if g.Grantee.Type != "owner-machines" || !g.Ports.All || g.IdleExpiry != 0 || g.ExpiresAt != nil || len(g.SSHAccounts) != 0 {
		t.Fatal("unexpected initial personal access")
	}
	gateway := first.Grants[1]
	if gateway.Grantee.Type != "gateway" || gateway.Ports.All || len(gateway.SSHAccounts) != 0 || len(gateway.Ports.Ranges) != 1 ||
		gateway.Ports.Ranges[0] != (docs.Range{Proto: "TCP", From: 8888, To: 8888}) {
		t.Fatal("expected only Jupyter's public HTTP port")
	}
	wider := first
	gateway.Ports = docs.Ports{All: true}
	wider.Grants = []docs.Grant{g, gateway}
	expectProblem(t, post(a, "owner", wider), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	f.expect(f.call(http.MethodGet, path(a)+"/draft?format=mesh", "member", nil), http.StatusNotFound, "unrelated member draft")
	f.expect(post(a, "member", first), http.StatusNotFound, "unrelated member upload")
	f.expect(f.call(http.MethodGet, path(a)+"/draft?format=mesh", "admin", nil), http.StatusForbidden, "admin personal draft")
	f.expect(post(a, "admin", first), http.StatusForbidden, "admin personal upload")

	// Neither a legacy unsalted signature nor a signature over the private
	// document instead of the public commitment can start a new chain.
	unsalted := first
	unsalted.Salt = ""
	for _, doc := range []docs.Policy{unsalted, first} {
		env := f.signEd(f.users["owner"], doc)
		expectProblem(t, f.call(http.MethodPost, path(a), "owner", env), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	}

	// Even a valid owner signature cannot replace a lease with another machine's.
	second := draft(b, "owner")
	wrong, binding := first, *first.Enrollment
	binding.Address = second.Enrollment.Address
	wrong.Enrollment = &binding
	expectProblem(t, post(a, "owner", wrong), http.StatusUnprocessableEntity, "mesh_enrollment_mismatch")
	f.expect(post(a, "owner", first), http.StatusCreated, "mesh policy genesis")
	expectProblem(t, post(a, "owner", first), http.StatusConflict, "mesh_head_changed")
	checkView(b, nil)
	f.expect(post(other, "member", draft(other, "member")), http.StatusCreated, "unrelated owner's mesh policy")
	f.expect(post(b, "owner", second), http.StatusCreated, "second personal mesh policy")
	checkView(a, map[uuid.UUID]int64{a: 1, b: 1})
	checkView(other, map[uuid.UUID]int64{other: 1})

	next := draft(a, "owner")
	raw, err := jcs.Marshal(first)
	if err != nil || next.Version != 2 || next.PrevHash != policy.HashBase64URL(raw) {
		t.Fatal("mesh successor did not bind the accepted head", err)
	}
	next.Grants = []docs.Grant{}
	f.expect(post(a, "owner", next), http.StatusCreated, "opt out of owner sharing")
	checkView(b, map[uuid.UUID]int64{a: 2, b: 1})
	if len(draft(a, "owner").Grants) != 0 {
		t.Fatal("draft restored an explicitly removed default grant")
	}
	member := f.users["member"]
	shared := draft(a, "owner")
	grant := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "user", ID: member.id.String(), ChainRootKeyID: policy.KeyIDFor(member.pub)}, docs.Ports{All: true}, time.Now())
	shared.Grants = []docs.Grant{grant}
	shared.Grants[0].ID = "invalid"
	expectProblem(t, post(a, "owner", shared), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	shared.Grants[0] = grant
	f.expect(post(a, "owner", shared), http.StatusCreated, "project a signed grant")
	edges, err := q.MeshNeighborEdges(ctx, other)
	if err != nil || len(edges) != 1 || edges[0].SourceID != other || edges[0].TargetID != a || edges[0].GrantID.String() != grant.ID {
		t.Fatal("missing cross-owner index", err)
	}
	remove := draft(a, "owner")
	remove.Grants = []docs.Grant{}
	f.expect(post(a, "owner", remove), http.StatusCreated, "remove sharing")
	restore := draft(a, "owner")
	restore.Grants = shared.Grants
	expectProblem(t, post(a, "owner", restore), http.StatusUnprocessableEntity, "grant_revoked")
	if edges, err := q.MeshNeighborEdges(ctx, other); err != nil || len(edges) != 0 {
		t.Fatal("retired grant remained discoverable", err)
	}
	// Transferring back must not revive a previous signature or a draft
	// captured before handover, even for a machine still on v1.
	legacy := f.enrollCLI("owner", "mesh-legacy")
	for _, id := range []uuid.UUID{a, legacy} {
		prepared := draft(id, "owner")
		for _, user := range []string{"member", "owner"} {
			if _, err := f.st.Pool().Exec(ctx, "UPDATE machines SET owner_user_id=$1 WHERE id=$2", f.users[user].id, id); err != nil {
				t.Fatal(err)
			}
			checkView(id, nil)
			expectProblem(t, f.call(http.MethodGet, path(id)+"/draft?format=mesh", user, nil), http.StatusConflict, "mesh_authority_changed")
		}
		expectProblem(t, post(id, "owner", prepared), http.StatusConflict, "mesh_authority_changed")
	}
	checkView(b, map[uuid.UUID]int64{b: 1})
}

func TestMeshDirectPasskeyRequired(t *testing.T) {
	sf := newSigningFixture(t)
	sk := newSessionKey(t)
	_, del := sf.register(sk, "sid-owner", "Safari", 24*time.Hour)
	path := "/api/v1/machines/" + sf.machine.String() + "/policy/draft?format=mesh"
	r := sf.callSID("GET", path, "owner", "sid-owner", nil)
	sf.expect(r, http.StatusOK, "portal mesh draft")
	var d gen.PolicyDraft
	mustJSON(t, r.body, &d)
	raw, err := policy.DecodeBase64URL(d.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var doc docs.Policy
	mustJSON(t, raw, &doc)
	prepareMeshDraft(t, &doc)
	commitment, payload := meshSigningInput(t, doc)
	input, err := jcs.Marshal(commitment)
	if err != nil {
		t.Fatal(err)
	}
	delegated := policy.NewEnvelope(payload, sk.sign(t, input))
	delegated.Chains = []policy.ChainProof{{Links: sf.links, Delegation: &del}}
	expectProblem(t, sf.upload("sid-owner", delegated), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	direct := policy.NewEnvelope(payload, sf.passkey.assert(t, input, 0, "", ""))
	direct.Chains = []policy.ChainProof{{Links: sf.links}}
	tampered := direct
	doc.Salt = policy.HashBase64URL(payload)
	altered, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Payload = policy.EncodeBase64URL(altered)
	expectProblem(t, sf.upload("sid-owner", tampered), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	accepted := sf.upload("sid-owner", direct)
	sf.expect(accepted, http.StatusCreated, "direct passkey")
	var result struct {
		HeadHash string `json:"headHash"`
	}
	mustJSON(t, accepted.body, &result)
	if result.HeadHash != policy.HashBase64URL(payload) {
		t.Fatal("mesh head must hash the full salted policy")
	}
	expectProblem(t, sf.upload("sid-owner", direct), http.StatusConflict, "mesh_head_changed")
}

// A lease that moves after the policy was signed leaves the head naming the old address. The next
// draft says so, carries the new address with the same grants, and one signature brings it into effect.
func TestMeshDraftReportsAMovedLease(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	q := f.st.Queries()
	id := f.enrollMachine("owner", "mesh-moved", "PERSONAL")
	path := "/api/v1/machines/" + id.String() + "/policy"
	draft := func() (docs.Policy, bool) {
		t.Helper()
		r := f.call(http.MethodGet, path+"/draft?format=mesh", "owner", nil)
		f.expect(r, http.StatusOK, "mesh policy draft")
		var d struct {
			Payload           string `json:"payload"`
			EnrollmentChanged bool   `json:"enrollmentChanged"`
		}
		mustJSON(t, r.body, &d)
		raw, err := policy.DecodeBase64URL(d.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var doc docs.Policy
		mustJSON(t, raw, &doc)
		prepareMeshDraft(t, &doc)
		return doc, d.EnrollmentChanged
	}
	sign := func(doc docs.Policy) {
		t.Helper()
		commitment, raw := meshSigningInput(t, doc)
		env := f.signEd(f.users["owner"], commitment)
		env.Payload = policy.EncodeBase64URL(raw)
		f.expect(f.call(http.MethodPost, path, "owner", env), http.StatusCreated, "sign mesh policy")
	}
	first, changed := draft()
	if changed {
		t.Fatal("a first draft reported a moved lease")
	}
	sign(first)
	if _, changed = draft(); changed {
		t.Fatal("an unchanged lease reported as moved")
	}
	old, err := q.GetMeshHost(ctx, uuid.NullUUID{UUID: id, Valid: true})
	if err != nil {
		t.Fatal(err)
	}
	moved := old + 1
	if moved&255 == 255 {
		moved = old - 1
	}
	if _, err = f.st.Pool().Exec(ctx, "UPDATE mesh_leases SET host_number = $1 WHERE machine_id = $2", moved, id); err != nil {
		t.Fatal(err)
	}
	next, changed := draft()
	lease, err := ipam.FromHost(moved)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || next.Version != 2 || next.Enrollment == nil || next.Enrollment.Address != lease.IPv4 || len(next.Grants) != len(first.Grants) {
		t.Fatalf("draft after the move: changed=%v version=%d", changed, next.Version)
	}
	sign(next)
	if _, changed = draft(); changed {
		t.Fatal("the signed address still reported as moved")
	}
	head, err := q.GetMeshHead(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	env, err := policy.DecodeEnvelope(head.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var signed docs.Policy
	mustJSON(t, raw, &signed)
	if head.Version != 2 || signed.Enrollment == nil || signed.Enrollment.Address != lease.IPv4 {
		t.Fatalf("the head does not carry the new address: version %d", head.Version)
	}
}
