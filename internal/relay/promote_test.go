package relay

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestPromotedCarrierCatchesUp: a daemon that changed networks reconnects on the same path while the relay still holds
// its dead carrier, so the new one is an additional carrier. When the dead one goes, the new carrier owns control and
// must get what every active carrier gets: the replay, ReplayComplete and the mesh view.
func TestPromotedCarrierCatchesUp(t *testing.T) {
	feed := newFakeFeed(t)
	mid := uuidOf(58)
	pub := testKey(58).Public().(ed25519.PublicKey)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/internal/mesh-view" {
			feed.serve(w, q)
			return
		}
		raw, err := proto.Marshal(&controlv1.MeshView{Machines: []*controlv1.MeshMachine{{
			MachineId: mid, PublicKey: pub, GenesisPolicy: []byte("origin"), Policies: [][]byte{{1}},
		}}})
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	r := startRelayOn(t, feed, func(c *Config) { c.FeedURL = srv.URL })
	id := newClientIdentity(t, 58, r.pki.roots)
	feed.machineKeyItem(mid, pub, ownerA)
	waitMachineKnown(t, r, mid, id.keyID)
	feed.addChange(mid, map[string]any{"changeKind": "disable_ssh"})
	waitFor(t, 5*time.Second, "reduction applied", func() bool { return len(r.dir.reductionsFor(mid)) == 1 })

	hello := func() *controlv1.Hello {
		h := daemonHello(mid, []byte("promoted-path-01"), false)
		h.Caps = []string{"mesh"}
		return h
	}
	replayed := func(e *controlv1.Envelope) bool { return e.GetReplayComplete() != nil }
	old := id.dial(t, r, transport.KindQUIC)
	first, _ := openControl(t, old, hello())
	if first.wait(5*time.Second, replayed) == nil {
		t.Fatal("first carrier got no replay")
	}
	second, _ := openControl(t, id.dial(t, r, transport.KindTCP), hello())
	if second.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("second carrier got no Welcome")
	}
	if second.wait(300*time.Millisecond, replayed) != nil {
		t.Fatal("an additional carrier got the replay while another owned control")
	}

	_ = old.Close()
	reduced := false
	if second.wait(5*time.Second, func(e *controlv1.Envelope) bool {
		reduced = reduced || e.GetReduction() != nil
		return replayed(e)
	}) == nil {
		t.Fatal("promoted carrier got no ReplayComplete")
	}
	if !reduced {
		t.Fatal("the reduction in force was not replayed to the promoted carrier")
	}
	if second.wait(5*time.Second, func(e *controlv1.Envelope) bool { return len(e.GetMeshView().GetMachines()) == 1 }) == nil {
		t.Fatal("promoted carrier got no mesh view")
	}
}
