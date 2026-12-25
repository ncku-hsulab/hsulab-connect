package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/transportserver"
)

// Only the HTTP upgrade listens on loopback. The overlay endpoint is a pipe,
// with a synthetic TCP address. There is deliberately no online relay carrier.
type edgePipe struct {
	net.Conn
	addr string
}

func (p edgePipe) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(p.addr))
}

func testTerminalEdge(t *testing.T, dial TerminalEdgeDialer) (*testRelay, terminalKey, TerminalEdgeRequest) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.BrowserOrigins = []string{testPortalOrigin}
	r := &Relay{
		cfg: cfg, dir: newDirectory(), metrics: newRelayMetrics(), adm: transportserver.NewAdmission(nil),
		browserPending: newBrowserPending(0, 0), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	r.hub = newHub(r)
	r.uplink = newUplink(r, "", nil)
	server := httptest.NewServer(r.TerminalEdgeHandler(dial))
	t.Cleanup(server.Close)
	r.browserLn = server.Listener
	mid := uuidOf(93)
	pub := testKey(92).Public().(ed25519.PublicKey)
	r.dir.setMachineKey(mid, policy.KeyIDFor(pub), pub, ownerA)
	key := newTerminalKey(94)
	now := time.Now()
	r.dir.setTerminalKey(terminalKeyRec{
		keyID: key.keyID, userID: ownerA, machineID: mid, pub: key.priv.Public().(ed25519.PublicKey),
		openUntil: now.Add(time.Minute), expiresAt: now.Add(time.Hour),
	}, now)
	return &testRelay{Relay: r}, key, TerminalEdgeRequest{
		MachineID: mid, MachineKeyID: policy.KeyIDFor(pub), UserID: ownerA, KeyID: key.keyID, GrantID: "owner", Account: "alice",
	}
}

func TestTerminalEdge(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	request := make(chan TerminalEdgeRequest, 1)
	r, key, want := testTerminalEdge(t, func(_ context.Context, req TerminalEdgeRequest) (net.Conn, error) {
		request <- req
		return edgePipe{a, "10.77.1.10:22"}, nil
	})
	c := dialBrowser(t, r, testPortalOrigin)
	h := clientstream.NewSSHHeader("spoofed", "ignored", want.MachineID, want.GrantID, want.Account)
	sendHello(t, c, key.keyID, key.priv, h)
	header, err := clientstream.ReadHeader(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-request; got != want {
		t.Fatal("dialer received an unverified identity")
	}
	prologue, err := clientstream.Prologue(header)
	expected, e := clientstream.Prologue(clientstream.NewSSHHeader(ownerA, key.keyID, want.MachineID, want.GrantID, want.Account))
	if err != nil || e != nil || !bytes.Equal(prologue, expected) || header.GetTargetMachineId() != "" {
		t.Fatal("Noise prologue differs from browser")
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	forward := func(src, dst net.Conn, data string) {
		t.Helper()
		if _, err := io.WriteString(src, data); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(data))
		if _, err := io.ReadFull(dst, got); err != nil || string(got) != data {
			t.Fatal("opaque bytes modified", err)
		}
	}
	forward(c, b, "\x00\x01proof\xff")
	forward(b, c, "\x00\x00noise\x02")
	change := changeRec{id: "revoked", kind: accesschange.KindSessionKey, userID: ownerA, keyID: key.keyID}
	r.dir.putChange(change)
	for _, apply := range r.changeEffects(change) {
		apply()
	}
	wantRefusal(t, c, goodbyeRevoked)
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("overlay not closed on revocation: %v", err)
	}
	waitFor(t, time.Second, "released terminal budget", func() bool {
		_, n := r.hub.streamCounts()
		return n == 0
	})
}

func TestTerminalEdgeRefusals(t *testing.T) {
	var dials atomic.Int32
	r, key, want := testTerminalEdge(t, func(context.Context, TerminalEdgeRequest) (net.Conn, error) {
		dials.Add(1)
		return nil, net.ErrClosed
	})
	wantRefusal(t, dialBrowser(t, r, "https://other.test"), refuseBrowserOrigin)
	for _, tc := range []struct {
		change func(*controlv1.StreamHeader)
		reason string
	}{
		{func(h *controlv1.StreamHeader) { h.Port = 80 }, refuseBrowserHelloInvalid},
		{func(h *controlv1.StreamHeader) { h.SshAccount = "" }, refuseBrowserHelloInvalid},
		{func(h *controlv1.StreamHeader) { h.Service = "web" }, refuseBrowserHelloInvalid},
		{func(h *controlv1.StreamHeader) { h.TargetMachineId = uuidOf(51) }, refuseBrowserMachineMismatch},
	} {
		c := dialBrowser(t, r, testPortalOrigin)
		h := clientstream.NewSSHHeader("", "", want.MachineID, want.GrantID, want.Account)
		tc.change(h)
		sendHello(t, c, key.keyID, key.priv, h)
		wantRefusal(t, c, tc.reason)
	}
	if dials.Load() != 0 {
		t.Fatal("invalid hello opened an overlay connection")
	}
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, key.keyID, key.priv, clientstream.NewSSHHeader("", "", want.MachineID, want.GrantID, want.Account))
	wantRefusal(t, c, refuseTargetOpen)
	if dials.Load() != 1 {
		t.Fatal("unexpected retries or no edge dial")
	}
	for _, addr := range []string{"10.77.1.1:80", "127.0.0.1:22", "10.77.0.1:22"} {
		if terminalDestination(edgePipe{addr: addr}) {
			t.Fatalf("unapproved terminal destination %s", addr)
		}
	}
}
