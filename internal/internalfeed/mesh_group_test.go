package internalfeed

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Use accepted database fixtures, as for mesh neighbor policies. Verification
// of the original signatures happens on upload and again on each daemon.
func testMeshGroup(t *testing.T, ids ...uuid.UUID) db.MeshGroupPeersRow {
	t.Helper()
	groupID := uuid.New()
	key := policy.KeyIDFor(make([]byte, 32))
	g := docs.Group{GroupID: groupID.String(), Type: docs.GroupType, Name: "private team", Version: 1, Signers: []string{key}}
	for _, id := range ids {
		g.Members = append(g.Members, id.String())
	}
	salts, err := docs.NewGroupSalts(g)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := docs.GroupCommitmentFor(g, salts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jcs.Marshal(commitment)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, policy.Signature{Type: policy.KeyTypeEd25519, KeyID: key})
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{{Payload: "private-chain"}}}}
	wire, err := jcs.Marshal(meshsigner.GroupDocument{Group: g, Salts: salts, Envelope: env})
	if err != nil {
		t.Fatal(err)
	}
	return db.MeshGroupPeersRow{GroupID: groupID, Version: 1, HeadHash: policy.HashBase64URL(payload), Document: wire, PeerIds: ids[1:]}
}

func testGroupReceipt(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	if json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 3 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case meshsigner.GroupApprovalPath:
		in["type"] = "hsulab.mesh-group-approval/1"
	case meshsigner.ApprovalPath:
		in["type"] = "hsulab.mesh-approval/1"
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	key := make([]byte, 32)
	now := time.Now().UTC().Truncate(time.Second)
	in["userId"] = uuid.NewString()
	in["publicKey"] = policy.EncodeBase64URL(key)
	in["keyId"] = policy.KeyIDFor(key)
	in["rootKeyId"] = policy.KeyIDFor([]byte("root"))
	in["issuedAt"] = now.Format(time.RFC3339)
	in["expiresAt"] = now.Add(10 * time.Minute).Format(time.RFC3339)
	body, _ := jcs.Marshal(in)
	_ = json.NewEncoder(w).Encode(meshsigner.Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
}

func TestMeshGroupProjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(testGroupReceipt))
	defer srv.Close()
	client := meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
	a, b, hidden := uuid.New(), uuid.New(), uuid.New()
	row := testMeshGroup(t, a, b, hidden)
	now := time.Now()
	nodes := map[uuid.UUID]*neighborNode{}
	grant := func(id uuid.UUID) docs.Grant {
		return docs.DefaultGrant(id.String(), docs.Grantee{Type: "group", ID: row.GroupID.String()}, docs.Ports{All: true}, now.Add(-time.Minute))
	}
	for _, id := range []uuid.UUID{a, b, hidden} {
		nodes[id] = &neighborNode{row: db.MeshNeighborNodesRow{ID: id, Kind: "LAB", Version: 1, HeadHash: policy.HashBase64URL(id[:])}, grants: map[string]docs.Grant{}, card: []byte("card")}
	}
	nodes[a].grants[a.String()] = grant(a)
	project := func(id uuid.UUID, prior *controlv1.MeshNeighbor) meshDiscovery {
		d := meshDiscovery{selected: map[uuid.UUID]*controlv1.MeshNeighbor{}}
		if prior != nil {
			d.selected[b] = prior
			d.neighbors = append(d.neighbors, prior)
		}
		input := row
		if id == b {
			input.PeerIds = []uuid.UUID{a, hidden}
		}
		d.addGroup(t.Context(), client, nodes[id], nodes, input, now)
		return d
	}
	deny := func() {
		t.Helper()
		if got := project(a, nil); len(got.pairs)+len(got.neighbors) != 0 {
			t.Fatal("disclosed an ineligible peer")
		}
	}
	deny()
	bad := grant(b)
	bad.Ports = docs.Ports{}
	nodes[b].grants[b.String()] = bad
	deny()
	bad = grant(b)
	bad.DeviceKey = policy.KeyIDFor(nodes[a].row.PublicKey)
	nodes[b].grants[b.String()] = bad
	deny()
	bad = grant(b)
	end := policy.NewTimestamp(now.Add(-time.Second))
	bad.ExpiresAt = &end
	nodes[b].grants[b.String()] = bad
	deny()
	nodes[b].grants[b.String()] = grant(b)
	for _, id := range []uuid.UUID{a, b} {
		got := project(id, nil)
		if len(got.pairs) != 1 || len(got.neighbors) != 1 {
			t.Fatal("missing reciprocal peer")
		}
		peer := b
		if id == b {
			peer = a
		}
		card, pair := got.neighbors[0], got.pairs[0]
		if !card.Reciprocal || card.Dial != (id.String() < peer.String()) || card.GrantId != max(a.String(), b.String()) {
			t.Fatal("asymmetric invite")
		}
		var p docs.PairProof
		if json.Unmarshal(pair.PairProof, &p) != nil || p.Source.MachineID != id.String() || p.Target.MachineID != peer.String() || len(pair.Approval) == 0 {
			t.Fatal("wrong proof")
		}
		for _, secret := range []string{hidden.String(), "private team", "private-chain", "members\"", "salts\""} {
			if bytes.Contains(pair.PairProof, []byte(secret)) || bytes.Contains(pair.Approval, []byte(secret)) {
				t.Fatal("private roster leaked")
			}
		}
	}
	prior := &controlv1.MeshNeighbor{GrantId: "direct", Dial: true}
	got := project(a, prior)
	if len(got.neighbors) != 1 || !prior.Reciprocal || prior.GrantId != "direct" || !prior.Dial {
		t.Fatal("group replaced direct grant")
	}
	nodes[a].row.Kind, nodes[b].row.Kind = "PERSONAL", "PERSONAL"
	if got = project(a, nil); len(got.pairs) != 1 || len(got.neighbors) != 0 {
		t.Fatal("duplicated own machine")
	}
	row.HeadHash = policy.HashBase64URL([]byte("another revision"))
	deny()
}
