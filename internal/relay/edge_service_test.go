//go:build connect2

package relay

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/pkg/connectedge"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestEdgeServiceScope(t *testing.T) {
	var audit atomic.Int32
	var mismatch atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.RequestURI() {
		case "/internal/edge-state?kind=gateway":
			routes := fmt.Sprintf(`[{"id":%q,"machineId":%q,"service":"app","port":8080}]`, uuidOf(91), uuidOf(92))
			keys := "[]"
			if mismatch.Load() {
				keys = "[{}]"
			}
			_, _ = fmt.Fprintf(w, `{"routes":%s,"machines":[],"terminalKeys":%s,"changes":[]}`, routes, keys)
		case "/internal/audit":
			audit.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected service request", q.URL.Path)
			http.NotFound(w, q)
		}
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.FeedURL = server.URL
	s := &edgeService{Relay: newServiceCore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Client()), kind: "gateway"}
	if err := s.receiveEdge(t.Context(), func() {}); err != nil {
		t.Fatal(err)
	}
	rt, ok := s.routes.resolve(t.Context(), uuidOf(91))
	if !ok || rt.approvedPort() != 8080 {
		t.Fatal("missing route")
	}
	mismatch.Store(true)
	if s.receiveEdge(t.Context(), func() {}) == nil {
		t.Fatal("accepted mixed role data")
	}
	s.withdraw()
	if rt.approvedPort() != 0 {
		t.Fatal("route still available")
	}
	s.uplink.auditOnly = true
	s.uplink.auditEvent(auditItem{Transport: "browser", Action: "session.open"})
	s.uplink.flush(t.Context())
	if audit.Load() != 1 {
		t.Fatal("audit missing")
	}
}

// Use the published package API over an actual QUIC carrier. Stop at the
// machine's binding reply: a missing target proof must not open a socket.
func TestEdgeServiceCarrier(t *testing.T) {
	for _, kind := range []string{"PERSONAL", "LAB"} {
		t.Run(kind, func(t *testing.T) { testEdgeCarrier(t, kind) })
	}
}

func testEdgeCarrier(t *testing.T, kind string) {
	owner := ownerA
	if kind == "LAB" {
		owner = ""
	}
	pub := func(n byte) ed25519.PublicKey { return testKey(n).Public().(ed25519.PublicKey) }
	enc := func(v any) []byte {
		b, err := jcs.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id, route := uuidOf(91), uuidOf(92)
	doc := docs.Policy{Type: docs.PolicyType, Machine: id, Version: 1, Salt: policy.EncodeBase64URL(make([]byte, 32)), Grants: []docs.Grant{}, Enrollment: &docs.Enrollment{Owner: ownerA, Name: "server", Kind: kind, KeyID: policy.KeyIDFor(pub(91)), Address: netip.MustParseAddr("10.77.1.50")}}
	commitment, err := docs.CommitmentFor(doc)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policy.NewEd25519Key(pub(93))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(signer, testKey(93), enc(commitment))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := docs.ExtractCardProof(policy.NewEnvelope(enc(doc), sig))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	root, kid := policy.KeyIDFor(pub(94)), policy.KeyIDFor(pub(95))
	body := enc(map[string]string{"type": "hsulab.mesh-signer/1", "userId": ownerA, "rootKeyId": root, "keyId": signer.ID, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339)})
	signed := enc(map[string]string{"kid": kid, "body": string(body), "signature": policy.EncodeBase64URL(ed25519.Sign(testKey(95), body))})
	n := &controlv1.MeshNeighbor{MachineId: id, GrantId: grantOne, Dial: true, PublicKey: pub(91), CardProof: enc(proof), RootKeyId: root, SignerPublicKey: pub(93), SignerProof: signed, Routes: []*controlv1.MeshRoute{{RouteId: route, Service: "app", Port: 8080}}}
	if kind == "LAB" {
		body = enc(map[string]any{"type": "hsulab.mesh-approval/1", "machineId": id, "version": 1, "policyHash": proof.PolicyHash, "publicKey": policy.EncodeBase64URL(pub(93)), "userId": ownerA, "rootKeyId": root, "keyId": signer.ID, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339)})
		n.RootKeyId, n.SignerPublicKey = "", nil
		n.SignerProof = enc(map[string]string{"kid": kid, "body": string(body), "signature": policy.EncodeBase64URL(ed25519.Sign(testKey(95), body))})
	}
	raw, err := proto.Marshal(&controlv1.MeshView{Neighbors: []*controlv1.MeshNeighbor{n}})
	if err != nil {
		t.Fatal(err)
	}
	feed := newFakeFeed(t)
	_, configure := scopedFeedTLS(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/internal/mesh-edge-view" {
			_, _ = w.Write(raw)
			return
		}
		feed.serve(w, q)
	}))
	r := startRelayOn(t, feed, configure)
	machine := setupMachine(t, r, newClientIdentity(t, 91, r.pki.roots), id, owner, []byte("edge-test"))
	portal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"keys":[{"kid":%q,"x":%q}]}`, kid, policy.EncodeBase64URL(pub(95)))
	}))
	defer portal.Close()
	var trust connectedge.Trust
	if err := trust.RefreshKeys(t.Context(), portal.Client(), portal.URL); err != nil {
		t.Fatal(err)
	}
	sess := newClientIdentity(t, 90, r.pki.roots).dial(t, r, transport.KindQUIC)
	client, err := connectedge.New("gateway", testKey(90), sess, &trust, policy.Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	var reached atomic.Bool
	acceptTargetStreams(t, machine.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		defer s.Close()
		if h.GetGrantId() != grantOne || h.GetRequester().GetDeviceKeyId() != policy.KeyIDFor(pub(90)) {
			t.Error("wrong requester")
			return
		}
		if _, err := mesh.ReadDatagram(s, make([]byte, 65535)); err == nil {
			reached.Store(true)
		}
	})
	waitFor(t, 3*time.Second, "signed edge binding", func() bool {
		select {
		case err := <-done:
			t.Fatal("carrier ended", err)
		default:
		}
		if c, err := client.DialGateway(ctx, route, id, "app", 8080); err == nil {
			_ = c.Close()
			t.Fatal("accepted missing binding")
		}
		return reached.Load()
	})
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected carrier cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("control session still open")
	}
}
