package relay

import (
	"crypto/ed25519"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestMeshEdgeCarrier(t *testing.T) {
	feed := newFakeFeed(t)
	var withdrawn atomic.Bool
	target := uuidOf(91)
	key := transport.KeyID(testKey(90).Public().(ed25519.PublicKey))
	pub := testKey(91).Public().(ed25519.PublicKey)
	srv, configure := scopedFeedTLS(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/internal/mesh-edge-view" {
			feed.serve(w, q)
			return
		}
		query := q.URL.Query()
		if query.Get("key") != key || query.Get("kind") != "gateway" || q.TLS == nil || len(q.TLS.VerifiedChains) == 0 {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		v := &controlv1.MeshView{}
		if !withdrawn.Load() {
			v.Neighbors = []*controlv1.MeshNeighbor{{MachineId: target, GrantId: grantOne, Dial: true, PublicKey: pub, CardProof: []byte("card"), SignerProof: []byte("proof"), Routes: []*controlv1.MeshRoute{{RouteId: uuidOf(92), Service: "app", Port: 8080}}}}
		}
		raw, err := proto.Marshal(v)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(raw)
	}))
	r := startRelayOn(t, feed, func(c *Config) { configure(c); c.FeedURL = srv.URL; c.MaxStreamsPerDevicePerMachine = 1 })
	machine := setupMachine(t, r, newClientIdentity(t, 91, r.pki.roots), target, ownerA, []byte("target-mesh-test"))
	edge := newClientIdentity(t, 90, r.pki.roots)
	wrong, _ := openControl(t, edge.dial(t, r, transport.KindQUIC), &controlv1.Hello{Kind: controlv1.ClientKind_CLIENT_KIND_WEB_TERMINAL})
	if why, ok := gotGoodbye(wrong, 3*time.Second); !ok || why != goodbyeUnknownKey {
		t.Fatal("gateway impersonated web terminal", why)
	}
	sess := edge.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, sess, &controlv1.Hello{Kind: controlv1.ClientKind_CLIENT_KIND_GATEWAY})
	if in.wait(3*time.Second, isWelcome) == nil {
		t.Fatal("missing edge welcome")
	}
	next := func() *controlv1.MeshView {
		return in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return e.GetMeshView() != nil }).GetMeshView()
	}
	if view := next(); len(view.GetNeighbors()) != 1 || len(view.GetMachines()) != 0 {
		t.Fatal("incorrect gateway view")
	}
	acceptTargetStreams(t, machine.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		if h.GetRequester().GetDeviceKeyId() != key || h.GetRequester().GetUserId() != "" || h.GetGrantId() != grantOne {
			t.Error("untrusted identity passed to target")
		}
		echo(h, s)
	})
	open := func(grant string) transport.Stream {
		return openMeshTestStream(t, sess, newStreamHeader(controlv1.StreamHeader_KIND_MESH, target, "", grant, 0))
	}
	requireMeshClosed(t, open("other"))
	s := open(grantOne)
	if _, err := s.Write([]byte("abc")); err != nil || string(readFull(t, s, 3, 3*time.Second)) != "abc" {
		t.Fatal("gateway relay", err)
	}
	requireMeshClosed(t, open(grantOne))
	withdrawn.Store(true)
	feed.add("access_view", "", map[string]any{})
	if view := next(); view == nil || len(view.Neighbors) != 0 {
		t.Fatal("withdrawal missing")
	}
	requireMeshClosed(t, s)
	requireMeshClosed(t, open(grantOne))
}
