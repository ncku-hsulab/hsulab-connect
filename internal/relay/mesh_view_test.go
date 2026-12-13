package relay

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestMeshViewReplayRefreshAndWithdrawal(t *testing.T) {
	feed := newFakeFeed(t)
	mid := uuidOf(55)
	local := testKey(55).Public().(ed25519.PublicKey)
	var calls atomic.Int32
	var mode atomic.Int32
	fetching := make(chan struct{})
	resume := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/internal/mesh-view" {
			feed.serve(w, q)
			return
		}
		if q.Method != http.MethodGet || q.URL.RawQuery != "machine="+mid {
			t.Error("unscoped request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state := mode.Load()
		if calls.Add(1) == 1 {
			close(fetching)
			select {
			case <-resume:
			case <-q.Context().Done():
				return
			}
		}
		if state == 2 {
			w.WriteHeader(http.StatusOK)
			return
		}
		if state == 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: mid, PublicKey: local, GenesisPolicy: []byte("origin"), Policies: [][]byte{{byte(state)}}}}}
		raw, err := proto.Marshal(view)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	r := startRelayOn(t, feed, func(c *Config) { c.FeedURL = srv.URL })
	id := newClientIdentity(t, 55, r.pki.roots)
	feed.machineKeyItem(mid, local, ownerA)
	waitMachineKnown(t, r, mid, id.keyID)
	hello := daemonHello(mid, []byte("mesh-view-path01"), false)
	hello.Caps = []string{"mesh"}
	in, _ := openControl(t, id.dial(t, r, transport.KindQUIC), hello)
	meshFrame := func(e *controlv1.Envelope) bool { return e.GetMeshView() != nil }
	first := in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return meshFrame(e) || e.GetReplayComplete() != nil })
	if first.GetReplayComplete() == nil {
		t.Fatal("mesh view before replay completion")
	}
	select {
	case <-fetching:
	case <-time.After(2 * time.Second):
		t.Fatal("no mesh view fetch")
	}
	invalidate := func(count int) {
		t.Helper()
		var seq uint64
		for range count {
			seq = feed.add("access_view", "", map[string]any{})
		}
		waitFor(t, 2*time.Second, "refresh hint", func() bool { return r.dir.lastFeedSeq() >= seq })
	}
	mode.Store(1)
	invalidate(12)
	close(resume)
	current := func() {
		t.Helper()
		v := in.wait(3*time.Second, meshFrame).GetMeshView()
		if len(v.GetMachines()) != 1 || v.GetMachines()[0].GetPolicies()[0][0] != 1 {
			t.Fatal("stale or missing mesh view")
		}
	}
	current()
	if calls.Load() != 2 {
		t.Fatal("refresh burst was not coalesced")
	}
	withdraw := func() {
		t.Helper()
		v := in.wait(2*time.Second, meshFrame).GetMeshView()
		if v == nil || len(v.GetMachines()) != 0 {
			t.Fatal("mesh withdrawal missing")
		}
	}
	// An unchanged refresh must not resend the signed history.
	invalidate(1)
	waitFor(t, 2*time.Second, "unchanged response", func() bool { return calls.Load() >= 3 })
	mode.Store(3)
	invalidate(1)
	withdraw()
	mode.Store(1)
	current() // Automatic recovery with no second hint.
	mode.Store(2)
	invalidate(1)
	withdraw()
}

func TestMeshViewScope(t *testing.T) {
	r := startRelay(t, nil)
	local, peer := uuidOf(56), uuidOf(57)
	id := newClientIdentity(t, 56, r.pki.roots)
	other := newClientIdentity(t, 57, r.pki.roots)
	a := id.key.Public().(ed25519.PublicKey)
	b := other.key.Public().(ed25519.PublicKey)
	r.feed.machineKeyItem(local, a, ownerA)
	r.feed.machineKeyItem(peer, b, ownerB)
	waitMachineKnown(t, r, peer, other.keyID)
	session := id.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, session, daemonHello(local, []byte("mesh-view-path02"), false))
	if in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return e.GetReplayComplete() != nil }) == nil {
		t.Fatal("no replay")
	}
	c := r.hub.activeCarrier(local)
	if c == nil || c.meshView.Load() != nil {
		t.Fatal("non-mesh daemon subscribed")
	}
	machine := func(name string, key ed25519.PublicKey) *controlv1.MeshMachine {
		return &controlv1.MeshMachine{MachineId: name, PublicKey: key, GenesisPolicy: []byte("genesis"), Policies: [][]byte{[]byte("signed")}}
	}
	self, foreign := machine(local, a), machine(peer, b)
	v := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{self}}
	if !r.meshScope(c, v) {
		t.Fatal("local view rejected")
	}
	pair := func(src, dst string) *controlv1.MeshGroupPair {
		raw, err := jcs.Marshal(docs.PairProof{Source: docs.GroupLeafProof{MachineID: src}, Target: docs.GroupLeafProof{MachineID: dst}})
		if err != nil {
			t.Fatal(err)
		}
		return &controlv1.MeshGroupPair{PairProof: raw, Approval: []byte("approval")}
	}
	v.GroupPairs = []*controlv1.MeshGroupPair{pair(local, peer)}
	if r.meshScope(c, v) {
		t.Fatal("leaked unrelated membership")
	}
	v.Neighbors = []*controlv1.MeshNeighbor{{PublicKey: b, CardProof: []byte("card"), SignerProof: []byte("signer"), GrantId: grantOne, Reciprocal: true}}
	if !r.meshScope(c, v) {
		t.Fatal("paired machines rejected")
	}
	v.GroupPairs[0] = pair(peer, local)
	if r.meshScope(c, v) {
		t.Fatal("wrong recipient accepted")
	}
	v.GroupPairs = nil
	v.Neighbors = nil
	edge := &controlv1.MeshEdge{Kind: "gateway", SignerProof: []byte("attestation")}
	v.Edges = []*controlv1.MeshEdge{edge}
	if !r.meshScope(c, v) || r.meshScope(c, &controlv1.MeshView{Edges: v.Edges}) {
		t.Fatal("invalid edge scope")
	}
	for _, bad := range []*controlv1.MeshEdge{edge, {Kind: "web-terminal"}, {Kind: "machine", SignerProof: edge.SignerProof}} {
		v.Edges = []*controlv1.MeshEdge{edge, bad}
		if r.meshScope(c, v) {
			t.Fatal("accepted invalid edge")
		}
	}
	v.Edges = nil
	for _, machines := range [][]*controlv1.MeshMachine{{foreign}, {self, foreign}, {self, self}, {machine(local, b)}} {
		v.Machines = machines
		if r.meshScope(c, v) {
			t.Fatal("accepted unscoped view")
		}
	}
}
