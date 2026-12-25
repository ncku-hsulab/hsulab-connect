package relay

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Stable identifiers for the scenarios. Machine, user and grant IDs are UUIDs, as the policy code
// expects.
const (
	ownerA   = "a0000000-0000-4000-8000-00000000000a"
	ownerB   = "b0000000-0000-4000-8000-00000000000b"
	grantOne = "c0000000-0000-4000-8000-000000000001"
)

func uuidOf(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// setupMachine enrolls a machine, publishes a policy with the given services and connects its
// daemon over QUIC. It waits until the relay considers the machine online.
func setupMachine(t *testing.T, r *testRelay, id testClientIdentity, machineID, owner string, pathID []byte, services ...map[string]any) *daemon {
	t.Helper()
	r.feed.machineKeyItem(machineID, id.key.Public().(ed25519.PublicKey), owner)
	r.feed.policyItem(machineID, 1, services...)
	waitMachineKnown(t, r, machineID, id.keyID)
	sess := id.dial(t, r, transport.KindQUIC)
	in, ctrl := openControl(t, sess, daemonHello(machineID, pathID, false))
	if in.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("daemon got no Welcome")
	}
	waitFor(t, 5*time.Second, "machine online", func() bool { return r.hub.isOnline(machineID) })
	return &daemon{sess: sess, ctrl: ctrl, in: in, machineID: machineID}
}

func TestRelayWithoutLegacyIngress(t *testing.T) {
	r := startRelay(t, func(cfg *Config) { cfg.TraefikAddr = DefaultConfig().TraefikAddr })
	if r.TraefikAddr() != nil || r.BrowserAddr() != nil {
		t.Fatal("relay opened a legacy ingress listener by default")
	}
}

// setupCLI enrolls a device key and connects a CLI over QUIC.
func setupCLI(t *testing.T, r *testRelay, id testClientIdentity, owner string) (transport.Session, *inbox) {
	t.Helper()
	r.feed.deviceItem(owner, id.key.Public().(ed25519.PublicKey))
	waitDeviceKnown(t, r, id.keyID)
	sess := id.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, sess, cliHello())
	if in.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("cli got no Welcome")
	}
	return sess, in
}

func forwardService(name string, port int) map[string]any {
	return map[string]any{"name": name, "protocol": "TCP", "port": port, "publicRoute": false}
}

func publicService(name string, port int) map[string]any {
	return map[string]any{"name": name, "protocol": "TCP", "port": port, "publicRoute": true}
}

// openForward opens a FORWARD request from a CLI session toward a machine service.
func openForward(t *testing.T, sess transport.Session, machineID, service, grant string, port uint32) transport.Stream {
	t.Helper()
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	s, err := sess.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(s, newStreamHeader(controlv1.StreamHeader_KIND_FORWARD, machineID, service, grant, port)); err != nil {
		t.Fatal(err)
	}
	return s
}

// gotGoodbye waits for a Goodbye on an inbox and returns its reason.
func gotGoodbye(in *inbox, timeout time.Duration) (string, bool) {
	env := in.wait(timeout, func(e *controlv1.Envelope) bool { _, ok := goodbyeReason(e); return ok })
	if env == nil {
		return "", false
	}
	return goodbyeReason(env)
}

// TestUnknownKeysGetGoodbye checks identity at Hello: an unknown machine key and an unknown CLI key
// are told why, and a protocol version the relay does not speak is refused.
func TestUnknownKeysGetGoodbye(t *testing.T) {
	// Each case has its own relay. An unknown key is blocked from its source address (PROTOCOL.md 12.1a, 12.21),
	// and every client in this test dials from the same loopback address.
	t.Run("daemon", func(t *testing.T) {
		r := startRelay(t, nil)
		stranger := newClientIdentity(t, 0x31, r.pki.roots)
		sess := stranger.dial(t, r, transport.KindQUIC)
		in, _ := openControl(t, sess, daemonHello(uuidOf(9), []byte("path-stranger-00"), false))
		if reason, ok := gotGoodbye(in, 5*time.Second); !ok || reason != goodbyeUnknownKey {
			t.Fatalf("daemon with unknown key: goodbye=%q ok=%v, want %q", reason, ok, goodbyeUnknownKey)
		}
		// Only the unknown key is blocked from the address (transportserver TestUnknownKeyPenaltyIsPerKey), not the
		// address: other clients behind the same NAT keep working (audit F7).
		if r.adm.Blocked(netip.MustParseAddr("127.0.0.1")) {
			t.Fatal("an unknown key blocked its whole source address")
		}
	})

	t.Run("cli", func(t *testing.T) {
		r := startRelay(t, nil)
		cli := newClientIdentity(t, 0x32, r.pki.roots)
		cs := cli.dial(t, r, transport.KindQUIC)
		cin, _ := openControl(t, cs, cliHello())
		if reason, ok := gotGoodbye(cin, 5*time.Second); !ok || reason != goodbyeUnknownKey {
			t.Fatalf("cli with unknown key: goodbye=%q ok=%v", reason, ok)
		}
	})

	t.Run("known key with a protocol error", func(t *testing.T) {
		r := startRelay(t, nil)
		known := newClientIdentity(t, 0x33, r.pki.roots)
		r.feed.machineKeyItem(uuidOf(10), known.key.Public().(ed25519.PublicKey), ownerA)
		ks := known.dial(t, r, transport.KindQUIC)
		bad := daemonHello(uuidOf(10), []byte("path-version-0000"), false)
		bad.ProtoVersion = 9
		kin, _ := openControl(t, ks, bad)
		if reason, ok := gotGoodbye(kin, 5*time.Second); !ok || reason != goodbyeProtoVersion {
			t.Fatalf("protocol version 9: goodbye=%q ok=%v", reason, ok)
		}
	})
}

// TestRevokedDeviceCutsStreamsWithinBudget opens a FORWARD stream from a CLI, checks that bytes flow
// and that the requester key is named in the header, then revokes the device key and grant. The
// stream must end within 2 s, the CLI must be told why, and a new session with the key is refused.
func TestRevokedDeviceCutsStreamsWithinBudget(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x41, r.pki.roots)
	cli := newClientIdentity(t, 0x42, r.pki.roots)
	mid := uuidOf(1)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-0000000000"), forwardService("svc", 8888))

	headers := make(chan *controlv1.StreamHeader, 4)
	acceptTargetStreams(t, dm.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		headers <- h
		echo(h, s)
	})
	cliSess, cin := setupCLI(t, r, cli, ownerA)

	s := openForward(t, cliSess, mid, "svc", grantOne, 8888)
	h := <-headers
	if h.GetRequester().GetDeviceKeyId() != cli.keyID || h.GetRequester().GetUserId() != ownerA {
		t.Fatalf("requester in header = %v, want key %s user %s", h.GetRequester(), cli.keyID, ownerA)
	}
	if h.GetGrantId() != grantOne || h.GetTargetMachineId() != "" {
		t.Fatalf("header grant/target = %q/%q", h.GetGrantId(), h.GetTargetMachineId())
	}
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, s, 4, 5*time.Second); string(got) != "ping" {
		t.Fatalf("echo = %q", got)
	}

	start := time.Now()
	r.feed.addChange(mid, map[string]any{"changeKind": "device_key", "userId": ownerA, "keyId": cli.keyID, "grantId": grantOne})
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := s.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream still open after revocation")
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("cut took %s, budget is 2 s", elapsed)
	}
	if reason, ok := gotGoodbye(cin, 2*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("cli goodbye = %q ok=%v, want %q", reason, ok, goodbyeRevoked)
	}
	if rv := dm.in.wait(2*time.Second, func(e *controlv1.Envelope) bool { return e.GetRevocations() != nil }); rv == nil {
		t.Fatal("daemon was not sent the revocation")
	}

	again := cli.dial(t, r, transport.KindQUIC)
	ain, _ := openControl(t, again, cliHello())
	if reason, ok := gotGoodbye(ain, 5*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("revoked key reconnect: goodbye=%q ok=%v", reason, ok)
	}
}

// TestExpiredGrantCutsLiveStream: a grant_expired change (written by the retention job when expiresAt passes) ends the
// open forward stream on that grant and tells the daemon, as a revocation does (S2, PROTOCOL.md 12.15).
func TestExpiredGrantCutsLiveStream(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x47, r.pki.roots)
	cli := newClientIdentity(t, 0x48, r.pki.roots)
	mid := uuidOf(5)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-expiry00000"), forwardService("svc", 8888))
	acceptTargetStreams(t, dm.sess, func(h *controlv1.StreamHeader, s transport.Stream) { echo(h, s) })
	cliSess, _ := setupCLI(t, r, cli, ownerA)

	s := openForward(t, cliSess, mid, "svc", grantOne, 8888)
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, s, 4, 5*time.Second); string(got) != "ping" {
		t.Fatalf("echo = %q", got)
	}
	r.feed.addChange(mid, map[string]any{"changeKind": "grant_expired", "grantId": grantOne})
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := s.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream still open after its grant expired")
	}
	rv := dm.in.wait(2*time.Second, func(e *controlv1.Envelope) bool {
		items := e.GetRevocations().GetItems()
		return len(items) == 1 && items[0].GetKind() == "grant" && items[0].GetGrantId() == grantOne
	})
	if rv == nil {
		t.Fatal("daemon was not told the grant ended")
	}
}

// TestRevokedGrantRefusesNewStreams checks that a grant revoked before a request is refused by the
// relay without reaching the target.
func TestRevokedGrantRefusesNewStreams(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x43, r.pki.roots)
	cli := newClientIdentity(t, 0x44, r.pki.roots)
	mid := uuidOf(2)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-0000000000"), forwardService("svc", 8888))
	reached := make(chan struct{}, 1)
	acceptTargetStreams(t, dm.sess, func(*controlv1.StreamHeader, transport.Stream) { reached <- struct{}{} })
	cliSess, _ := setupCLI(t, r, cli, ownerA)

	r.feed.addChange(mid, map[string]any{"changeKind": "grant_revoked", "grantId": grantOne})
	waitFor(t, 5*time.Second, "grant revoked", func() bool { return r.dir.grantRevoked(grantOne) })
	s := openForward(t, cliSess, mid, "svc", grantOne, 8888)
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := s.Read(make([]byte, 1)); err == nil {
		t.Fatal("stream for a revoked grant was not closed")
	}
	select {
	case <-reached:
		t.Fatal("revoked grant reached the target")
	default:
	}
}

// TestMachineRemovalSaysGoodbye checks that removing a machine closes its daemon with removed.
func TestMachineRemovalSaysGoodbye(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x45, r.pki.roots)
	mid := uuidOf(3)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-0000000000"))
	start := time.Now()
	r.feed.addChange(mid, map[string]any{"changeKind": "machine_removed"})
	reason, ok := gotGoodbye(dm.in, 2*time.Second)
	if !ok || reason != goodbyeRemoved {
		t.Fatalf("daemon goodbye = %q ok=%v, want %q", reason, ok, goodbyeRemoved)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatalf("removal took %s", time.Since(start))
	}
}

// TestAdditionalCarrierAndResumeMigration covers the S3 follow-ups. A second carrier with the same
// path ID is an additional carrier and does not disturb control. A carrier that resumes takes over
// control; the old control stream closes without a Goodbye, and streams use the new carrier.
func TestAdditionalCarrierAndResumeMigration(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x46, r.pki.roots)
	mid := uuidOf(4)
	path := []byte("0123456789abcdef")
	first := setupMachine(t, r, mach, mid, ownerA, path, forwardService("svc", 8888))

	tcp := mach.dial(t, r, transport.KindTCP)
	bin, _ := openControl(t, tcp, daemonHello(mid, path, false))
	if bin.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("additional carrier got no Welcome")
	}
	if reason, ok := gotGoodbye(first.in, 300*time.Millisecond); ok {
		t.Fatalf("first carrier was told %q by an additional carrier", reason)
	}
	if n := carriersOf(r.Relay, mid); n != 2 {
		t.Fatalf("carriers of the path = %d, want 2", n)
	}
	checkConnected := func(version, os string, kind transport.Kind) {
		t.Helper()
		body := scrapeTrafficMetrics(t, r)
		want := fmt.Sprintf("relay_machine_connected{machine_id=%q,version=%q,os=%q,transport=%q} 1\n", mid, version, os, kind)
		if !strings.Contains(body, "# TYPE relay_machine_connected gauge\n") ||
			strings.Count(body, "relay_machine_connected{") != 1 || !strings.Contains(body, want) {
			t.Errorf("expected one connected machine sample %q, scrape:\n%s", want, body)
		}
	}
	checkConnected("unknown", "unknown", transport.KindQUIC)

	migrated := dialWS(t, r, mach)
	hello := daemonHello(mid, path, true)
	hello.DaemonVersion = "1.2.3"
	hello.Os = "unsafe os"
	min, _ := openControl(t, migrated, hello)
	if min.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("migrated carrier got no Welcome")
	}
	if !first.in.closed(2 * time.Second) {
		t.Fatal("old control stream was not closed after migration")
	}
	if !r.hub.isOnline(mid) {
		t.Fatal("machine went offline during migration")
	}
	checkConnected("1.2.3", "other", transport.KindWS)

	cli := newClientIdentity(t, 0x47, r.pki.roots)
	cliSess, _ := setupCLI(t, r, cli, ownerA)
	headers := make(chan *controlv1.StreamHeader, 2)
	acceptTargetStreams(t, migrated, func(h *controlv1.StreamHeader, s transport.Stream) {
		headers <- h
		echo(h, s)
	})
	s := openForward(t, cliSess, mid, "svc", "", 8888)
	select {
	case <-headers:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not reach the migrated carrier")
	}
	_ = s.Close()
	_ = tcp.Close()
	_ = migrated.Close()
	waitFor(t, 5*time.Second, "machine offline", func() bool { return !r.hub.isOnline(mid) })
	if strings.Contains(scrapeTrafficMetrics(t, r), "relay_machine_connected{") {
		t.Error("disconnected machine still has a connection gauge series")
	}
}

// TestDifferentPathReplacesSession checks that a different path ID replaces the active session and
// tells the old one why.
func TestDifferentPathReplacesSession(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x48, r.pki.roots)
	mid := uuidOf(5)
	old := setupMachine(t, r, mach, mid, ownerA, []byte("path-old-0000000"))

	other := mach.dial(t, r, transport.KindTCP)
	newIn, _ := openControl(t, other, daemonHello(mid, []byte("path-new-0000000"), false))
	if newIn.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("replacement got no Welcome")
	}
	if reason, ok := gotGoodbye(old.in, 2*time.Second); !ok || reason != goodbyeReplaced {
		t.Fatalf("old session goodbye = %q ok=%v, want %q", reason, ok, goodbyeReplaced)
	}
	if got := r.metrics.replacements.Value(); got != 1 {
		t.Fatalf("replacements = %d, want 1", got)
	}
}

// TestCarrierOnTheWebSocketPath checks that a daemon can join over WebSocket on the same TLS port.
func TestCarrierOnTheWebSocketPath(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x49, r.pki.roots)
	mid := uuidOf(6)
	r.feed.machineKeyItem(mid, mach.key.Public().(ed25519.PublicKey), ownerA)
	waitMachineKnown(t, r, mid, mach.keyID)
	sess := dialWS(t, r, mach)
	in, _ := openControl(t, sess, daemonHello(mid, []byte("path-ws-00000000"), false))
	if in.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("no Welcome over WebSocket")
	}
	waitFor(t, 5*time.Second, "ws machine online", func() bool { return r.hub.isOnline(mid) })
}

// TestHTTPRouteSplicesAndStripsHeader covers the Traefik leg: the route header is removed, plain
// requests get Connection: close, a WebSocket upgrade passes through with its headers, and private
// or unknown routes are refused before the target sees anything.
func TestHTTPRouteSplicesAndStripsHeader(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x4a, r.pki.roots)
	mid := uuidOf(7)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-route-000000"),
		publicService("web", 8080), forwardService("private", 9090))
	r.feed.add("route_attach", mid, map[string]any{"routeId": "route-web", "service": "web", "port": 8080})
	r.feed.add("route_attach", mid, map[string]any{"routeId": "route-ws", "service": "web", "port": 8080})
	r.feed.add("route_attach", mid, map[string]any{"routeId": "route-private", "service": "private", "port": 9090})
	waitFor(t, 5*time.Second, "routes known", func() bool {
		_, _, _, ok1 := r.dir.routeTarget("route-web")
		_, _, _, ok2 := r.dir.routeTarget("route-private")
		_, _, _, ok3 := r.dir.routeTarget("route-ws")
		return ok1 && ok2 && ok3
	})

	heads := make(chan string, 4)
	acceptTargetStreams(t, dm.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		defer func() { _ = s.Close() }()
		if h.GetKind() != controlv1.StreamHeader_KIND_HTTP_ROUTE || (h.GetRouteId() != "route-web" && h.GetRouteId() != "route-ws") {
			heads <- "bad header " + h.String()
			return
		}
		br := bufio.NewReader(s)
		var head strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		heads <- head.String()
		if strings.Contains(head.String(), "Upgrade: websocket") {
			_, _ = s.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
			_, _ = io.Copy(s, br)
			return
		}
		_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	})

	conn := dialTraefik(t, r)
	_, _ = conn.Write([]byte("GET /app HTTP/1.1\r\nHost: app.example\r\nX-HsuLab-Route: route-web\r\nConnection: keep-alive\r\n\r\n"))
	resp, _ := io.ReadAll(conn)
	if !strings.Contains(string(resp), "200 OK") || !strings.HasSuffix(string(resp), "ok") {
		t.Fatalf("plain response = %q", resp)
	}
	got := <-heads
	if strings.Contains(strings.ToLower(got), "x-hsulab-route") {
		t.Fatalf("route header reached the target: %q", got)
	}
	if !strings.Contains(got, "Connection: close\r\n") || strings.Contains(got, "keep-alive") {
		t.Fatalf("plain request head not rewritten to Connection: close: %q", got)
	}

	body := scrapeTrafficMetrics(t, r)
	plainLabels := fmt.Sprintf(`machine_id="%s",user_id="",route_id="route-web"`, mid)
	for _, line := range []string{
		fmt.Sprintf("relay_user_streams_opened_total{%s,kind=%q} 1\n", plainLabels, controlv1.StreamHeader_KIND_HTTP_ROUTE.String()),
		fmt.Sprintf("relay_user_bytes_total{%s,direction=\"target_to_requester\"} 2\n", plainLabels),
	} {
		if !strings.Contains(body, line) {
			t.Errorf("plain HTTP route metrics missing %q", line)
		}
	}

	ws := dialTraefik(t, r)
	_, _ = ws.Write([]byte("GET /ws HTTP/1.1\r\nHost: app.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-HsuLab-Route: route-ws\r\nSec-WebSocket-Version: 13\r\n\r\n"))
	br := bufio.NewReader(ws)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade status = %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	upgradeHead := <-heads
	if strings.Contains(strings.ToLower(upgradeHead), "x-hsulab-route") || !strings.Contains(upgradeHead, "Upgrade: websocket") {
		t.Fatalf("upgrade head reached target wrong: %q", upgradeHead)
	}
	_, _ = ws.Write([]byte("frame-1"))
	echoBuf := make([]byte, 7)
	if _, err := io.ReadFull(br, echoBuf); err != nil || string(echoBuf) != "frame-1" {
		t.Fatalf("spliced upgrade echo = %q, %v", echoBuf, err)
	}
	wsLabels := fmt.Sprintf(`machine_id="%s",user_id="",route_id="route-ws"`, mid)
	wsGauge := "relay_user_streams_open{" + wsLabels + "}"
	waitFor(t, 5*time.Second, "live route metrics", func() bool {
		body := scrapeTrafficMetrics(t, r)
		return strings.Contains(body, wsGauge+" 1\n") &&
			strings.Contains(body, fmt.Sprintf("relay_user_streams_opened_total{%s,kind=%q} 1\n", wsLabels, controlv1.StreamHeader_KIND_HTTP_ROUTE.String())) &&
			strings.Contains(body, fmt.Sprintf("relay_user_bytes_total{%s,direction=\"requester_to_target\"} 7\n", wsLabels))
	})
	_ = ws.Close()
	waitFor(t, 5*time.Second, "closed route gauge removed", func() bool {
		return !strings.Contains(scrapeTrafficMetrics(t, r), wsGauge)
	})

	priv := dialTraefik(t, r)
	_, _ = priv.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nX-HsuLab-Route: route-private\r\n\r\n"))
	if resp, _ := io.ReadAll(priv); !strings.Contains(string(resp), "403") {
		t.Fatalf("private route status = %q, want 403", resp)
	}
	unk := dialTraefik(t, r)
	_, _ = unk.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nX-HsuLab-Route: nope\r\n\r\n"))
	if resp, _ := io.ReadAll(unk); !strings.Contains(string(resp), "404") {
		t.Fatalf("unknown route status = %q, want 404", resp)
	}
	none := dialTraefik(t, r)
	_, _ = none.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	if resp, _ := io.ReadAll(none); !strings.Contains(string(resp), "400") {
		t.Fatalf("missing route header status = %q, want 400", resp)
	}
}

func dialTraefik(t *testing.T, r *testRelay) net.Conn {
	t.Helper()
	dctx, dcancel := timeoutCtx(5 * time.Second)
	defer dcancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", r.TraefikAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// TestForwardSplicesWithoutInspection sends random bytes through a FORWARD stream in both directions.
// The relay must copy them unchanged, because it never terminates the Noise session.
func TestForwardSplicesWithoutInspection(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x4b, r.pki.roots)
	cli := newClientIdentity(t, 0x4c, r.pki.roots)
	mid := uuidOf(8)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-fwd-0000000"), forwardService("svc", 8888))
	acceptTargetStreams(t, dm.sess, echo)
	cliSess, _ := setupCLI(t, r, cli, ownerA)

	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	s := openForward(t, cliSess, mid, "svc", "", 8888)
	go func() { _, _ = s.Write(payload) }()
	got := readFull(t, s, len(payload), 10*time.Second)
	if !bytes.Equal(got, payload) {
		t.Fatal("bytes changed while spliced")
	}
}

// TestGrantNoticeFansOutToOwnerOnly checks that a grant notice from one machine reaches the owner's
// other online machines, never the origin and never another owner's machine, and that connect-api
// gets the notice for its queue.
func TestGrantNoticeFansOutToOwnerOnly(t *testing.T) {
	r := startRelay(t, nil)
	keyA := newClientIdentity(t, 0x51, r.pki.roots)
	keyB := newClientIdentity(t, 0x52, r.pki.roots)
	keyC := newClientIdentity(t, 0x53, r.pki.roots)
	dmA := setupMachine(t, r, keyA, uuidOf(11), ownerA, []byte("path-fan-a-000000"))
	dmB := setupMachine(t, r, keyB, uuidOf(12), ownerA, []byte("path-fan-b-000000"))
	dmC := setupMachine(t, r, keyC, uuidOf(13), ownerB, []byte("path-fan-c-000000"))

	notice := signedGrantNotice(t, uuidOf(11), keyA.key)
	dmA.send(t, &controlv1.Envelope{Body: &controlv1.Envelope_GrantNoticeOut{
		GrantNoticeOut: &controlv1.GrantNoticeOut{Notice: notice},
	}})

	env := dmB.in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return e.GetGrantNotice() != nil })
	if env == nil {
		t.Fatal("owner's other machine did not receive the grant notice")
	}
	if env.GetGrantNotice().GetOriginMachineId() != uuidOf(11) || !bytes.Equal(env.GetGrantNotice().GetNotice(), notice) {
		t.Fatal("grant notice forwarded with the wrong origin or bytes")
	}
	isNotice := func(e *controlv1.Envelope) bool { return e.GetGrantNotice() != nil }
	if dmC.in.wait(500*time.Millisecond, isNotice) != nil {
		t.Fatal("another owner's machine received the grant notice")
	}
	if dmA.in.wait(300*time.Millisecond, isNotice) != nil {
		t.Fatal("origin machine received its own grant notice")
	}
	waitFor(t, 3*time.Second, "grant notice queued for connect-api", func() bool {
		r.uplinkMu.Lock()
		defer r.uplinkMu.Unlock()
		for _, item := range r.uplink.reportQ {
			if strings.Contains(string(item.raw), `"type":"grant_notice"`) {
				return true
			}
		}
		return false
	})
}

// signedGrantNotice builds a canonical grant notice signed by key, as the daemon does.
func signedGrantNotice(t *testing.T, machineID string, key ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := jcs.Marshal(map[string]any{
		"type": "hsulab.grant-notice/1", "machineId": machineID, "grantId": grantOne, "policyVersion": 1,
		"grantee":     map[string]any{"type": "user", "id": ownerA, "chainRootKeyId": transport.KeyID(key.Public().(ed25519.PublicKey))},
		"permissions": []any{"FORWARD"},
		"issuedAt":    "2026-11-29T12:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	pk, err := policy.NewEd25519Key(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pk, key, raw)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := policy.NewEnvelope(raw, sig).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// TestStreamCeilingRefusesExtraStreams sets a ceiling of two streams per machine. The third request
// is closed without reaching the target, and the refusal is counted.
func TestStreamCeilingRefusesExtraStreams(t *testing.T) {
	r := startRelay(t, func(c *Config) { c.MaxStreamsPerMachine = 2 })
	mach := newClientIdentity(t, 0x54, r.pki.roots)
	cli := newClientIdentity(t, 0x55, r.pki.roots)
	mid := uuidOf(14)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-cap-0000000"), forwardService("svc", 8888))
	acceptTargetStreams(t, dm.sess, func(_ *controlv1.StreamHeader, s transport.Stream) {
		_, _ = io.Copy(io.Discard, s)
	})
	cliSess, _ := setupCLI(t, r, cli, ownerA)

	for i := 0; i < 2; i++ {
		openForward(t, cliSess, mid, "svc", "", 8888)
	}
	waitFor(t, 3*time.Second, "two streams reserved", func() bool {
		per, _ := r.hub.streamCounts()
		return per[mid] == 2
	})
	over := openForward(t, cliSess, mid, "svc", "", 8888)
	_ = over.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil {
		t.Fatal("third stream was not refused")
	}
	if got := counterValue(r.metrics.refused, refuseStreamLimit); got < 1 {
		t.Fatalf("stream_limit refusals = %d", got)
	}
}

// counterValue reads one series of a counter family.
func counterValue(c *counterVec, label string) uint64 {
	return c.Value(label)
}

// TestMetricsLiveModeAndRange checks that a watcher switches the daemon to 2 s samples, that a
// sample reaches the watcher, that the stored sample answers the range query, and that the daemon
// returns to 60 s when the watcher leaves.
func TestMetricsLiveModeAndRange(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x56, r.pki.roots)
	mid := uuidOf(15)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-met-0000000"))

	dm.send(t, reportFrame(t, &controlv1.Metrics{CpuPercent: 3.5, MemoryUsedBytes: 1024}))
	waitFor(t, 3*time.Second, "first sample stored", func() bool {
		return len(r.meta.rangeSamples(mid, time.Hour)) == 1
	})

	ctx, cancel := timeoutCtx(20 * time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.InternalAddr().String()+"/internal/machines/"+mid+"/metrics/live", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	live := func(e *controlv1.Envelope) bool {
		return e.GetMetricsMode() != nil && e.GetMetricsMode().GetIntervalMs() == metricsLiveMS
	}
	if dm.in.wait(3*time.Second, live) == nil {
		t.Fatal("daemon was not switched to 2 s samples")
	}
	dm.send(t, reportFrame(t, &controlv1.Metrics{CpuPercent: 42.5}))
	buf := bufio.NewReader(resp.Body)
	line, err := buf.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: ") || !strings.Contains(line, `"cpuPercent":42.5`) {
		t.Fatalf("live sample = %q, %v", line, err)
	}

	cancel()
	idle := func(e *controlv1.Envelope) bool {
		return e.GetMetricsMode() != nil && e.GetMetricsMode().GetIntervalMs() == metricsIdleMS
	}
	waitFor(t, 3*time.Second, "watchers gone", func() bool { return !r.meta.watching(mid) })
	if dm.in.wait(3*time.Second, idle) == nil {
		t.Fatal("daemon was not returned to 60 s samples")
	}
}

// TestCommandDeliveryAndAck checks that a command reaches a connected daemon, stays pending until
// its CommandResult, and is then removed.
func TestCommandDeliveryAndAck(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x57, r.pki.roots)
	mid := uuidOf(16)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-cmd-0000000"))
	r.feed.add("command", mid, map[string]any{"commandId": "cmd-1", "commandKind": "RESTART"})
	cmd := dm.in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return e.GetCommand() != nil })
	if cmd == nil || cmd.GetCommand().GetId() != "cmd-1" || cmd.GetCommand().GetKind() != controlv1.CommandKind_COMMAND_KIND_RESTART {
		t.Fatalf("command not delivered: %v", cmd)
	}
	waitFor(t, 3*time.Second, "command pending", func() bool { return len(r.hub.pendingCommands(mid)) == 1 })
	dm.send(t, reportFrame(t, &controlv1.CommandResult{Id: "cmd-1", Ok: true}))
	waitFor(t, 3*time.Second, "command finished", func() bool { return len(r.hub.pendingCommands(mid)) == 0 })
}

// TestRouteConnectionNeverReachesAnotherRoute: two requests for different public routes, sent on one Traefik connection,
// must never reach the wrong machine. The first target answers with a keep-alive response and keeps its stream open, so
// any later bytes from the same connection would show up on it. Neither the first target nor the second one may receive
// the second request (PROTOCOL.md 8.x, route connections).
func TestRouteConnectionNeverReachesAnotherRoute(t *testing.T) {
	r := startRelay(t, nil)
	machA := newClientIdentity(t, 0x4c, r.pki.roots)
	midA := uuidOf(20)
	dA := setupMachine(t, r, machA, midA, ownerA, []byte("path-route-a-0000"), publicService("web", 8080))
	r.feed.add("route_attach", midA, map[string]any{"routeId": "route-web-a", "service": "web", "port": 8080})
	machB := newClientIdentity(t, 0x4d, r.pki.roots)
	midB := uuidOf(21)
	dB := setupMachine(t, r, machB, midB, ownerA, []byte("path-route-b-0000"), publicService("app", 8081))
	r.feed.add("route_attach", midB, map[string]any{"routeId": "route-app-b", "service": "app", "port": 8081})
	waitFor(t, 5*time.Second, "both routes known", func() bool {
		_, _, _, ok1 := r.dir.routeTarget("route-web-a")
		_, _, _, ok2 := r.dir.routeTarget("route-app-b")
		return ok1 && ok2
	})

	var reqsToB, bytesAfterFirstOnA atomic.Int64
	acceptTargetStreams(t, dB.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		reqsToB.Add(1)
		_ = s.Close()
	})
	acceptTargetStreams(t, dA.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		br := bufio.NewReader(s)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		// Keep-alive answer: the target does not close, so the stream stays open for whatever follows.
		_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: keep-alive\r\n\r\nA"))
		_ = s.SetDeadline(time.Now().Add(time.Second))
		n, _ := io.Copy(io.Discard, br)
		bytesAfterFirstOnA.Add(n)
		_ = s.Close()
	})

	conn := dialTraefik(t, r)
	_, _ = conn.Write([]byte(
		"GET /a HTTP/1.1\r\nHost: a.example\r\nX-HsuLab-Route: route-web-a\r\n\r\n" +
			"GET /b HTTP/1.1\r\nHost: b.example\r\nX-HsuLab-Route: route-app-b\r\n\r\n"))
	resp, _ := io.ReadAll(conn)
	if strings.Count(string(resp), "HTTP/1.1 200") > 1 {
		t.Fatalf("two responses on one connection: %q", resp)
	}
	if !strings.HasSuffix(string(resp), "A") {
		t.Fatalf("first request not answered by its own route: %q", resp)
	}
	if n := bytesAfterFirstOnA.Load(); n != 0 {
		t.Fatalf("the first machine received %d bytes after its first request", n)
	}
	if n := reqsToB.Load(); n != 0 {
		t.Fatalf("the second machine received %d streams from a connection that named route-web-a", n)
	}
}
