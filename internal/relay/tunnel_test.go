package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// upgradeTunnel opens the outer WebSocket only, with no inner handshake.
// It returns the HTTP status of a refused upgrade.
func upgradeTunnel(ctx context.Context, r *testRelay) (*websocket.Conn, int, error) {
	ws, resp, err := websocket.Dial(ctx, tunnelURLOf(r, transport.TunnelPath), nil)
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	return ws, status, err
}

// startTunnelRelay starts a relay with the tunnel listener. The tunnel certificate is the test relay certificate, so
// the test PKI's roots stand in for the pinned tunnel CA. There is no Traefik in front, so the outer leg is ws://.
func startTunnelRelay(t *testing.T, mutate func(*Config)) *testRelay {
	t.Helper()
	return startRelay(t, func(c *Config) {
		c.TunnelAddr = "127.0.0.1:0"
		c.TunnelCertFile, c.TunnelKeyFile = c.CertFile, c.KeyFile
		if mutate != nil {
			mutate(c)
		}
	})
}

func tunnelURLOf(r *testRelay, path string) string { return "ws://" + r.TunnelAddr().String() + path }

// dialTunnel connects over the tunnel only, as the client race would.
func (id testClientIdentity) dialTunnel(t *testing.T, r *testRelay) (transport.Session, error) {
	t.Helper()
	c := &transport.Client{TLS: &tls.Config{Certificates: []tls.Certificate{id.cert}}, TunnelRoots: r.pki.roots}
	target := transport.Target{Host: testServerName, TunnelURL: tunnelURLOf(r, transport.TunnelPath)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path, err := c.DialPath(ctx, target, transport.DialOptions{Force: transport.KindWSTunnel})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = path.Close() })
	return path, nil
}

// A daemon on the tunnel is admitted like any other, carries data streams, is labeled ws-tunnel in the metrics and
// recorded as ws in presence (the machines table keeps quic, tcp and ws).
func TestTunnelCarriesADaemon(t *testing.T) {
	r := startTunnelRelay(t, nil)
	mach := newClientIdentity(t, 0x61, r.pki.roots)
	mid := uuidOf(61)
	r.feed.machineKeyItem(mid, mach.key.Public().(ed25519.PublicKey), ownerA)
	r.feed.policyItem(mid, 1, forwardService("svc", 8888))
	waitMachineKnown(t, r, mid, mach.keyID)
	sess, err := mach.dialTunnel(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Kind() != transport.KindWSTunnel {
		t.Fatalf("kind = %s", sess.Kind())
	}
	in, _ := openControl(t, sess, daemonHello(mid, []byte("tunnel-path-0001"), false))
	if in.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("daemon on the tunnel got no Welcome")
	}
	waitFor(t, 5*time.Second, "machine online", func() bool { return r.hub.isOnline(mid) })

	cli := newClientIdentity(t, 0x62, r.pki.roots)
	cliSess, _ := setupCLI(t, r, cli, ownerA)
	got := make(chan *controlv1.StreamHeader, 1)
	acceptTargetStreams(t, sess, func(h *controlv1.StreamHeader, s transport.Stream) { got <- h; echo(h, s) })
	s := openForward(t, cliSess, mid, "svc", "", 8888)
	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not reach the machine on the tunnel")
	}
	_ = s.Close()

	body := scrapeTrafficMetrics(t, r)
	for _, want := range []string{
		`relay_tunnel_handshakes_total{result="opened"} 1` + "\n",
		`relay_sessions_admitted_total{role="daemon",transport="ws-tunnel"} 1` + "\n",
		"relay_tunnel_pending 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape has no %q", want)
		}
	}
	waitFor(t, 5*time.Second, "presence posted", func() bool {
		r.uplink.flush(context.Background())
		r.feed.mu.Lock()
		defer r.feed.mu.Unlock()
		for _, b := range r.feed.posts["/internal/presence"] {
			if strings.Contains(string(b), mid) {
				if strings.Contains(string(b), `"transport":"ws-tunnel"`) {
					t.Fatalf("presence names the tunnel kind: %s", b)
				}
				return strings.Contains(string(b), `"transport":"ws"`)
			}
		}
		return false
	})
}

// The tunnel listener answers nothing but the upgrade, and the upgrade gives nothing without the inner mutual TLS.
func TestTunnelAnswersNothingWithoutInnerMTLS(t *testing.T) {
	r := startTunnelRelay(t, nil)
	base := "http://" + r.TunnelAddr().String()
	for _, tc := range []struct{ method, path string }{
		{"GET", "/"},
		{"GET", transport.WebSocketPath},
		{"GET", "/v1/browser"},
		{"GET", "/metrics"},
		{"GET", "/healthz"},
		{"GET", "/internal/snapshot"},
		{"GET", transport.TunnelPath + "/x"},
		{"POST", transport.TunnelPath},
		{"GET", transport.TunnelPath}, // the last: not an upgrade
	} {
		req, _ := http.NewRequestWithContext(context.Background(), tc.method, base+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 400 || strings.Contains(string(b), "relay_") {
			t.Errorf("%s %s = %d %q", tc.method, tc.path, resp.StatusCode, b)
		}
	}

	// A client without a certificate, and one that speaks no TLS at all, get no session.
	noCert := newClientIdentity(t, 0x63, r.pki.roots)
	noCert.cert = tls.Certificate{}
	// In TLS 1.3 the client finishes before the server checks its certificate, so the dial may return; the session
	// must end without carrying anything.
	if sess, err := noCert.dialTunnel(t, r); err == nil {
		select {
		case <-sess.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("inner TLS without a client certificate kept a session")
		}
	}
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	ws, _, err := upgradeTunnel(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	_, _ = nc.Write([]byte("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := io.ReadAll(nc); len(n) > 0 && strings.Contains(string(n), "relay_") {
		t.Fatalf("plaintext inside the tunnel got an answer: %q (%v)", n, err)
	}
	_ = nc.Close()
	waitFor(t, 5*time.Second, "inner TLS failures counted", func() bool {
		return strings.Contains(scrapeTrafficMetrics(t, r), `relay_tunnel_handshakes_total{result="inner_tls"} 2`+"\n")
	})
	if !strings.Contains(scrapeTrafficMetrics(t, r), `relay_handshake_failures_total{reason="tunnel_inner_tls"} 2`+"\n") {
		t.Error("tunnel failures are not in relay_handshake_failures_total")
	}

	// relay.hsulab.net's TLS port does not serve the tunnel path either.
	id := newClientIdentity(t, 0x64, r.pki.roots)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{id.cert}, RootCAs: r.pki.roots, ServerName: testServerName,
		NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS13,
	}}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+r.TLSAddr().String()+transport.TunnelPath, nil)
	if resp, err := hc.Do(req); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("TLS port %s = %d, want 404", transport.TunnelPath, resp.StatusCode)
		}
	}
}

// An upgrade that never starts the inner handshake is closed at the deadline, frees its pending slot and penalizes its
// source.
func TestTunnelInnerHandshakeDeadline(t *testing.T) {
	r := startTunnelRelay(t, func(c *Config) { c.tunnelHandshakeTimeout = 200 * time.Millisecond })
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	ws, _, err := upgradeTunnel(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.CloseNow() }()
	start := time.Now()
	if _, _, err := ws.Read(ctx); err == nil {
		t.Fatal("the relay sent data before any handshake")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("closed after %s", d)
	}
	waitFor(t, 3*time.Second, "timeout counted", func() bool {
		body := scrapeTrafficMetrics(t, r)
		return strings.Contains(body, `relay_tunnel_handshakes_total{result="timeout"} 1`+"\n") &&
			strings.Contains(body, "relay_tunnel_pending 0\n")
	})
	if r.adm.Stats().SourcePenalties.Load() == 0 {
		t.Error("a timed-out handshake did not penalize its source")
	}
}

// One source cannot hold more than tunnelPendingPerSource unfinished handshakes.
func TestTunnelPendingBoundPerSource(t *testing.T) {
	r := startTunnelRelay(t, nil)
	ctx, cancel := timeoutCtx(10 * time.Second)
	defer cancel()
	for i := range tunnelPendingPerSource {
		ws, _, err := upgradeTunnel(ctx, r)
		if err != nil {
			t.Fatalf("upgrade %d: %v", i, err)
		}
		defer func() { _ = ws.CloseNow() }()
	}
	_, status, err := upgradeTunnel(ctx, r)
	if err == nil || status != http.StatusTooManyRequests {
		t.Fatalf("upgrade over the bound: %d %v", status, err)
	}
	if !strings.Contains(scrapeTrafficMetrics(t, r), `relay_tunnel_handshakes_total{result="pending"} 1`+"\n") {
		t.Error("pending refusal not counted")
	}
}

func TestTunnelConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TunnelAddr = ":8091"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "TUNNEL_CERT_FILE") {
		t.Fatalf("tunnel without a certificate: %v", err)
	}
	cfg.TunnelAddr = "8091"
	cfg.TunnelCertFile, cfg.TunnelKeyFile = "a", "b"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "TUNNEL_ADDR") {
		t.Fatalf("bad tunnel address: %v", err)
	}
}
