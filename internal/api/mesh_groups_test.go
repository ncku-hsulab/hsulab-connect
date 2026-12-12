package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestMeshGroupRevisions(t *testing.T) {
	const path = "/api/v1/mesh-groups"
	var portal atomic.Pointer[pkUser]
	f := newFixtureDeps(t, api.Deps{Store: storetest.Open(t), MeshSigner: meshApprovalPortal(t, &portal, meshsigner.GroupApprovalPath)}, nil)
	a := f.enrollMachine("admin", "gpu-a", "LAB")
	b := f.enrollMachine("owner", "gpu-b", "PERSONAL")
	admin, root := addMeshSigner(t, f, "group-admin", true)
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = true WHERE id = $1", admin.id); err != nil {
		t.Fatal(err)
	}
	portal.Store(admin)
	id := uuid.New()
	sign := func(version uint64, prev string, members ...string) (meshsigner.GroupDocument, string) {
		t.Helper()
		g := docs.Group{Type: docs.GroupType, GroupID: id.String(), Name: "GPU", Version: version, PrevHash: prev, Members: members, Signers: []string{policy.KeyIDFor(admin.passkey.cose)}}
		salts, err := docs.NewGroupSalts(g)
		if err != nil {
			t.Fatal(err)
		}
		c, err := docs.GroupCommitmentFor(g, salts)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := jcs.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.NewEnvelope(payload, admin.passkey.assert(t, payload, 0, "", ""))
		env.Chains = []policy.ChainProof{{Links: []policy.Envelope{root}}}
		return meshsigner.GroupDocument{Group: g, Salts: salts, Envelope: env}, policy.HashBase64URL(payload)
	}
	check := func(doc meshsigner.GroupDocument, hash string, peers int) {
		t.Helper()
		res := f.call(http.MethodGet, path, admin.name, nil)
		f.expect(res, http.StatusOK, "list mesh groups")
		var out struct {
			Items []struct {
				GroupID, Name, HeadHash string
				Version                 uint64
				Members                 []string
			}
		}
		mustJSON(t, res.body, &out)
		if len(out.Items) != 1 || res.header.Get("Cache-Control") != "no-store" {
			t.Fatal("expected only the current group, without caching")
		}
		item := out.Items[0]
		if item.GroupID != id.String() || item.Name != doc.Group.Name || item.HeadHash != hash || item.Version != doc.Group.Version || !slices.Equal(item.Members, doc.Group.Members) {
			t.Fatal("wrong group revision")
		}
		for _, field := range []string{"salts", "envelope", "signature", "chains"} {
			if bytes.Contains(res.body, []byte(field)) {
				t.Fatal("signing material in summary")
			}
		}
		for _, mid := range []uuid.UUID{a, b} {
			rows, err := f.st.Queries().MeshGroupPeers(t.Context(), mid)
			if err != nil || len(rows) != peers {
				t.Fatalf("unexpected peers for %s: %d, %v", mid, len(rows), err)
			}
			if peers != 0 && (len(rows[0].PeerIds) != 1 || rows[0].PeerIds[0] == mid || rows[0].HeadHash != hash) {
				t.Fatal("incorrect membership index")
			}
		}
	}
	first, hash := sign(1, "", a.String(), b.String())
	expectProblem(t, f.call(http.MethodGet, path, "member", nil), http.StatusForbidden, "not_a_signer")
	expectProblem(t, f.call(http.MethodPost, path, "member", first), http.StatusForbidden, "not_a_signer")
	tampered := first
	tampered.Group.Members = []string{a.String()}
	expectProblem(t, f.call(http.MethodPost, path, admin.name, tampered), http.StatusUnprocessableEntity, "mesh_group_invalid")
	post := func(doc meshsigner.GroupDocument) response { return f.call(http.MethodPost, path, admin.name, doc) }
	created := post(first)
	f.expect(created, http.StatusCreated, "create mesh group")
	var head struct{ HeadHash string }
	if json.Unmarshal(created.body, &head) != nil || head.HeadHash != hash {
		t.Fatal("head must hash the signed commitment")
	}
	check(first, hash, 1)
	expectProblem(t, post(first), http.StatusConflict, "mesh_group_changed")
	invalid, _ := sign(2, hash, a.String(), uuid.NewString())
	expectProblem(t, post(invalid), http.StatusUnprocessableEntity, "mesh_group_invalid")
	second, next := sign(2, hash, a.String())
	// A live Portal refusal must roll back both history and the membership index.
	portal.Store(nil)
	expectProblem(t, post(second), http.StatusServiceUnavailable, "mesh_approval_unavailable")
	check(first, hash, 1)
	portal.Store(admin)
	f.expect(post(second), http.StatusCreated, "remove group member")
	check(second, next, 0)
	stale, _ := sign(3, hash, a.String(), b.String())
	expectProblem(t, post(stale), http.StatusConflict, "mesh_group_changed")
	check(second, next, 0)
}
