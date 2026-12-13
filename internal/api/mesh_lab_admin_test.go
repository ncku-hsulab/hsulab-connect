package api_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// The Portal stub has its own live role, independent of Connect's directory
// mirror. Only the public commitment and the signing root should reach it.
func meshApprovalPortal(t *testing.T, current *atomic.Pointer[pkUser], path string) *meshsigner.Client {
	t.Helper()
	_, stream, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MachineID, GroupID, GroupHash string
			Version                       uint64
			PolicyHash                    string
			Approval                      struct {
				UserID, RootKeyID, KeyID string
				Links                    []policy.Envelope
				Commitment               any
				Signature                policy.Signature
			}
		}
		var machine docs.Commitment
		var group docs.GroupCommitment
		req.Approval.Commitment = &machine
		if path == meshsigner.GroupApprovalPath {
			req.Approval.Commitment = &group
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if r.Method != http.MethodPost || r.URL.Path != path || r.Header.Get("Authorization") != "Bearer test" || dec.Decode(&req) != nil {
			t.Error("unexpected Portal request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		u, a := current.Load(), req.Approval
		if u == nil || a.UserID != u.id.String() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		pin := policy.PinnedKey{ID: policy.KeyIDFor(u.passkey.cose), Public: u.passkey.cose, Type: policy.KeyTypeWebAuthn}
		payload, err := jcs.Marshal(a.Commitment)
		kind, idField, id, hashField, hash := "hsulab.mesh-approval/1", "machineId", req.MachineID, "policyHash", req.PolicyHash
		bound := machine.Type == docs.CommitmentType && machine.PolicyHash == req.PolicyHash && req.GroupID == "" && req.GroupHash == ""
		if path == meshsigner.GroupApprovalPath {
			kind, idField, id, hashField, hash = "hsulab.mesh-group-approval/1", "groupId", req.GroupID, "groupHash", req.GroupHash
			bound = group.Type == docs.GroupCommitmentType && group.GroupID == req.GroupID && group.Version == req.Version && policy.HashBase64URL(payload) == req.GroupHash && req.MachineID == "" && req.PolicyHash == ""
		}
		v := policy.Verifier{RPID: passkeyTestRPID, Origins: []string{testPortal}}
		if err != nil || a.KeyID != pin.ID || a.RootKeyID != pin.ID || a.Links == nil || len(a.Links) != 0 ||
			!bound ||
			v.VerifyPayload(payload, []policy.Signature{a.Signature}, []policy.PinnedKey{pin}) != nil {
			t.Error("failed to bind Portal approval to the administrator and commitment")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		body, err := jcs.Marshal(map[string]any{
			"type": kind, idField: id, "version": req.Version, hashField: hash,
			"userId": a.UserID, "rootKeyId": a.RootKeyID, "keyId": a.KeyID, "publicKey": policy.EncodeBase64URL(pin.Public),
			"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
		})
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(meshsigner.Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(stream, body))})
	}))
	t.Cleanup(srv.Close)
	return meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
}

func addMeshSigner(t *testing.T, f *fixture, name string, claim bool) (*pkUser, policy.Envelope) {
	t.Helper()
	ctx := t.Context()
	pk := &pkFixture{t: t, st: f.st, users: map[string]*pkUser{}}
	u := pk.addUser(name, true)
	f.users[name] = &user{id: u.id, name: name, sid: "sid-" + name, admin: claim}
	raw := chainRootDoc(t, u, time.Now())
	env := policy.NewEnvelope(raw, u.passkey.assert(t, raw, 0, "", ""))
	canonical, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Queries().InsertDeviceKeyInGeneration(ctx, db.InsertDeviceKeyInGenerationParams{
		UserID: u.id, Kind: "PASSKEY", PublicKey: u.passkey.cose, CredentialID: u.passkey.credID,
		Label: "Passkey", LinkEnvelope: canonical, ChainGeneration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	return u, env
}

func TestMeshLabAdminHandover(t *testing.T) {
	var portal atomic.Pointer[pkUser]
	f := newFixtureDeps(t, api.Deps{Store: storetest.Open(t), MeshSigner: meshApprovalPortal(t, &portal, meshsigner.ApprovalPath)}, nil)
	ctx := t.Context()
	machine := f.enrollMachine("admin", "mesh-lab", "LAB")
	path := "/api/v1/machines/" + machine.String() + "/policy"
	draftPath := path + "/draft?format=mesh"
	old, _ := addMeshSigner(t, f, "outgoing", true)
	next, _ := addMeshSigner(t, f, "incoming", false)
	syncAdmin := func(u *pkUser) {
		t.Helper()
		if _, err := f.st.Pool().Exec(ctx, "UPDATE directory_users SET admin = (id = $1)", u.id); err != nil {
			t.Fatal(err)
		}
	}
	draft := func(u *pkUser) (docs.Policy, []policy.ChainProof) {
		t.Helper()
		res := f.call(http.MethodGet, draftPath, u.name, nil)
		f.expect(res, http.StatusOK, "LAB draft")
		var d struct {
			Payload string
			Signers []policy.SignerChain
			Chains  []policy.ChainProof
		}
		mustJSON(t, res.body, &d)
		want := policy.SignerChain{UserID: u.id.String(), RootKeyID: policy.KeyIDFor(u.passkey.cose)}
		if len(d.Signers) != 1 || d.Signers[0] != want || len(d.Chains) != 1 || len(d.Chains[0].Links) != 1 {
			t.Fatal("draft used historical administrators")
		}
		raw, err := policy.DecodeBase64URL(d.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var doc docs.Policy
		mustJSON(t, raw, &doc)
		if doc.Enrollment == nil || doc.Enrollment.Kind != "LAB" || doc.Enrollment.Owner != f.users["admin"].id.String() {
			t.Fatal("management changed enrollment")
		}
		prepareMeshDraft(t, &doc)
		return doc, d.Chains
	}
	sign := func(u *pkUser, doc docs.Policy, chains []policy.ChainProof) policy.Envelope {
		t.Helper()
		commitment, payload := meshSigningInput(t, doc)
		input, err := jcs.Marshal(commitment)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.NewEnvelope(payload, u.passkey.assert(t, input, 0, "", ""))
		env.Chains = chains
		return env
	}
	portal.Store(old)
	syncAdmin(old)
	first, chain := draft(old)
	grant := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "role", ID: f.roleLab.String()}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 8080, To: 8080}}}, time.Now())
	first.Grants = []docs.Grant{grant}
	f.expect(f.call(http.MethodPost, path, old.name, sign(old, first, chain)), http.StatusCreated, "first LAB policy")
	pending, oldChain := draft(old)
	pending.Grants = []docs.Grant{}
	stale := sign(old, pending, oldChain)

	// Portal removes the role just before the write. Even the tentative
	// removal of the existing grant must roll back with the rejected head.
	portal.Store(next)
	expectProblem(t, f.call(http.MethodPost, path, old.name, stale), http.StatusServiceUnavailable, "mesh_approval_unavailable")
	syncAdmin(next)
	// Tokens still claim the previous roles. The mirror wins in both directions.
	expectProblem(t, f.call(http.MethodGet, draftPath, old.name, nil), http.StatusForbidden, "not_a_signer")
	expectProblem(t, f.call(http.MethodPost, path, old.name, stale), http.StatusForbidden, "not_a_signer")
	expectProblem(t, f.call(http.MethodPost, path, next.name, stale), http.StatusUnprocessableEntity, "mesh_policy_invalid")
	successor, newChain := draft(next)
	original, _ := jcs.Marshal(first.Grants)
	kept, _ := jcs.Marshal(successor.Grants)
	_, payload := meshSigningInput(t, first)
	if successor.Version != 2 || successor.PrevHash != policy.HashBase64URL(payload) || !bytes.Equal(original, kept) {
		t.Fatal("handover rewrote history or reset existing grants")
	}
	f.expect(f.call(http.MethodPost, path, next.name, sign(next, successor, newChain)), http.StatusCreated, "new administrator signs LAB policy")
	rows, err := f.st.Queries().MeshOwnerView(ctx, machine)
	if err != nil || len(rows) != 2 || rows[0].Version != 1 || rows[1].Version != 2 {
		t.Fatal("invalid LAB history", err)
	}
}
