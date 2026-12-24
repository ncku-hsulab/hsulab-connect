package api_test

import (
	"bytes"
	"crypto/rand"
	"maps"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api/gen"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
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
		want := docs.Enrollment{KeyID: policy.KeyIDFor(m.PublicKey), Name: m.Name, Owner: f.users[user].id.String(), Kind: "PERSONAL"}
		if doc.Enrollment == nil || *doc.Enrollment != want {
			t.Fatal("draft did not bind the enrolled machine and identity")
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

	// The owner never signs an address, not even the machine's own.
	second := draft(b, "owner")
	wrong, binding := first, *first.Enrollment
	binding.LeasedAddress = netip.MustParseAddr("10.77.9.9")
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
	// Only a role may keep access without an idle expiry, and no other period is accepted.
	lasting := draft(a, "owner")
	role := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "role", ID: f.roleLab.String()}, docs.Ports{All: true}, time.Now())
	person := grant
	person.IdleExpiry, role.IdleExpiry = 0, 0
	lasting.Grants = []docs.Grant{person, role}
	expectProblem(t, post(a, "owner", lasting), http.StatusUnprocessableEntity, "mesh_idle_invalid")
	role.IdleExpiry = 60
	lasting.Grants = []docs.Grant{grant, role}
	expectProblem(t, post(a, "owner", lasting), http.StatusUnprocessableEntity, "mesh_idle_invalid")
	role.IdleExpiry = 0
	lasting.Grants = []docs.Grant{grant, role}
	f.expect(post(a, "owner", lasting), http.StatusCreated, "role grant without an idle expiry")
	if got := draft(a, "owner").Grants; len(got) != 2 || got[1].ID != role.ID || got[1].IdleExpiry != 0 {
		t.Fatalf("successor changed the role grant: %+v", got)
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

// A lease that moves after the policy was signed needs nobody's signature: the same head goes out
// with the new address, including a head from a release that still signed the old one.
func TestMovedLeaseKeepsTheSignedPolicy(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	q := f.st.Queries()
	id := f.enrollMachine("owner", "mesh-moved", "PERSONAL")
	path := "/api/v1/machines/" + id.String() + "/policy"
	draft := func() (docs.Policy, string, bool) {
		t.Helper()
		r := f.call(http.MethodGet, path+"/draft?format=mesh", "owner", nil)
		f.expect(r, http.StatusOK, "mesh policy draft")
		var d struct {
			Payload           string `json:"payload"`
			Address           string `json:"address"`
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
		return doc, d.Address, d.EnrollmentChanged
	}
	first, before, _ := draft()
	old := netip.MustParseAddr(before)
	enrollment := *first.Enrollment
	enrollment.LeasedAddress = old
	first.Enrollment = &enrollment
	commitment, raw := meshSigningInput(t, first)
	env := f.signEd(f.users["owner"], commitment)
	env.Payload = policy.EncodeBase64URL(raw)
	body, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := q.InsertMeshPolicy(ctx, db.InsertMeshPolicyParams{MachineID: id, Version: 1, HeadHash: policy.HashBase64URL(raw), Envelope: body, UploadedByUserID: f.users["owner"].id}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.st.Pool().Exec(ctx, "UPDATE mesh_leases SET host_number = host_number % 250 + 51201 WHERE machine_id = $1", id); err != nil {
		t.Fatal(err)
	}
	next, after, changed := draft()
	if changed || after == before || next.Version != 2 || next.Enrollment == nil || next.Enrollment.LeasedAddress.IsValid() || len(next.Grants) != len(first.Grants) {
		t.Fatalf("draft after the move: changed=%v address=%s version=%d", changed, after, next.Version)
	}
	rows, err := q.MeshOwnerView(ctx, id)
	if err != nil || len(rows) != 1 {
		t.Fatal("the signed policy left the view", err)
	}
	if lease, err := ipam.FromHost(rows[0].HostNumber); err != nil || lease.IPv4.String() != after {
		t.Fatal("the view does not carry the new address", err)
	}
}
