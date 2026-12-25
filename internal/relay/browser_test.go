package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

const testPortalOrigin = "https://portal.test"

// startBrowserRelay starts a relay with the browser endpoint on loopback.
func startBrowserRelay(t *testing.T, mutate func(*Config)) *testRelay {
	t.Helper()
	return startRelay(t, func(c *Config) {
		c.BrowserAddr = "127.0.0.1:0"
		c.BrowserOrigins = []string{testPortalOrigin}
		if mutate != nil {
			mutate(c)
		}
	})
}

// terminalKey is a browser terminal key of a test: its private half signs the hello.
type terminalKey struct {
	priv  ed25519.PrivateKey
	keyID string
}

func newTerminalKey(seed byte) terminalKey {
	k := testKey(seed)
	return terminalKey{priv: k, keyID: policy.KeyIDFor(k.Public().(ed25519.PublicKey))}
}

// feedTerminalKey publishes a terminal key for (user, machine) with the given windows.
func feedTerminalKey(r *testRelay, k terminalKey, userID, machineID string, openUntil, expiresAt time.Time) {
	r.feed.add(kindTerminalKey, machineID, map[string]any{
		"userId": userID, "keyId": k.keyID,
		"publicKey": base64.RawURLEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey)),
		"noiseKey":  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"openUntil": openUntil.UTC().Format(time.RFC3339), "expiresAt": expiresAt.UTC().Format(time.RFC3339),
	})
}

// liveTerminalKey publishes a key that may open streams now, and waits until the relay holds it.
func liveTerminalKey(t *testing.T, r *testRelay, k terminalKey, userID, machineID string) {
	t.Helper()
	now := time.Now()
	feedTerminalKey(r, k, userID, machineID, now.Add(10*time.Minute), now.Add(time.Hour))
	waitTerminalKey(t, r, k.keyID)
}

func waitTerminalKey(t *testing.T, r *testRelay, keyID string) {
	t.Helper()
	waitFor(t, 5*time.Second, "terminal key applied", func() bool {
		r.dir.mu.RLock()
		defer r.dir.mu.RUnlock()
		_, ok := r.dir.terminalKeys[keyID]
		return ok
	})
}

// dialBrowser opens the browser endpoint with an Origin ("" sends none) and returns the WebSocket as a
// byte stream.
func dialBrowser(t *testing.T, r *testRelay, origin string) net.Conn {
	t.Helper()
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	ws, resp, err := websocket.Dial(ctx, "ws://"+r.BrowserAddr().String()+browserPath, &websocket.DialOptions{HTTPHeader: hdr})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial browser endpoint: %v", err)
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	t.Cleanup(func() { _ = nc.Close() })
	return nc
}

// sshHeader is the header a browser signs: SSH to machineID, no requester.
func sshHeader(machineID string) *controlv1.StreamHeader {
	return &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_SSH, Port: clientstream.SSHPort, GrantId: "owner", TargetMachineId: machineID}
}

// sendHello reads the challenge and answers it with h signed by signer, naming keyID.
func sendHello(t *testing.T, c net.Conn, keyID string, signer ed25519.PrivateKey, h *controlv1.StreamHeader) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	ch, err := clientstream.ReadBrowserChallenge(c)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	if ch.GetServerTimeUnixMs() == 0 {
		t.Fatal("challenge has no server time")
	}
	msg, err := clientstream.BrowserAuthMessage(ch.GetNonce(), h)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientstream.WriteBrowserHello(c, &controlv1.BrowserHello{
		TerminalKeyId: keyID, Signature: ed25519.Sign(signer, msg), Header: h,
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
}

// closeOf reads until the stream ends and returns the close status and reason (-1 for a read error that is
// not a close frame).
func closeOf(t *testing.T, c net.Conn, timeout time.Duration) (websocket.StatusCode, string) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, c)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			return websocket.StatusNormalClosure, ""
		}
		var ce websocket.CloseError
		if errors.As(err, &ce) {
			return ce.Code, ce.Reason
		}
		return -1, err.Error()
	case <-time.After(timeout):
		t.Fatal("browser stream was not closed")
		return 0, ""
	}
}

func wantRefusal(t *testing.T, c net.Conn, code string) {
	t.Helper()
	status, reason := closeOf(t, c, 5*time.Second)
	if status != browserRefusalStatus || reason != code {
		t.Fatalf("close = %d %q, want %d %q", status, reason, browserRefusalStatus, code)
	}
}

// TestBrowserStreamSplices checks the accepted path: the target gets the SSH header with the terminal key as
// requester and no target machine, the bytes after the hello pass through unchanged, the open is counted and
// audited with transport browser, and the target's end closes the WebSocket normally.
func TestBrowserStreamSplices(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0x91, r.pki.roots)
	mid := uuidOf(91)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-001"))
	headers := make(chan *controlv1.StreamHeader, 1)
	acceptTargetStreams(t, dm.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		headers <- h
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		_, _ = s.Write(buf)
		_ = s.Close()
	})
	k := newTerminalKey(0x92)
	liveTerminalKey(t, r, k, ownerA, mid)

	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, k.priv, sshHeader(mid))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	h := <-headers
	if h.GetKind() != controlv1.StreamHeader_KIND_SSH || h.GetTargetMachineId() != "" || h.GetGrantId() != "owner" || h.GetPort() != clientstream.SSHPort {
		t.Fatalf("target header = %v", h)
	}
	if h.GetRequester().GetUserId() != ownerA || h.GetRequester().GetDeviceKeyId() != k.keyID {
		t.Fatalf("requester = %v, want user %s key %s", h.GetRequester(), ownerA, k.keyID)
	}
	// The prologue both ends bind is the same: the browser's header with the requester the relay set.
	want := sshHeader(mid)
	want.Requester = &controlv1.Requester{UserId: ownerA, DeviceKeyId: k.keyID}
	p1, _ := clientstream.Prologue(want)
	p2, _ := clientstream.Prologue(h)
	if string(p1) != string(p2) {
		t.Fatal("target prologue differs from the browser's")
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	_ = c.SetDeadline(time.Time{})
	if status, reason := closeOf(t, c, 5*time.Second); status != websocket.StatusNormalClosure {
		t.Fatalf("close after target end = %d %q, want 1000", status, reason)
	}
	if got := counterValue(r.metrics.browserStreams, "opened"); got != 1 {
		t.Fatalf("browser opened = %d", got)
	}
	waitFor(t, 10*time.Second, "browser session.open audit", func() bool {
		r.uplink.flush(context.Background())
		r.feed.mu.Lock()
		defer r.feed.mu.Unlock()
		for _, body := range r.feed.posts["/internal/audit"] {
			var items []map[string]any
			if json.Unmarshal(body, &items) != nil {
				continue
			}
			for _, it := range items {
				if it["action"] == "session.open" && it["transport"] == browserTransport && it["userId"] == ownerA && it["machineId"] == mid {
					// The event names the terminal key, the session and the client address, so it can be traced (12.8).
					if it["keyId"] == k.keyID && it["sessionId"] != "" && it["sourceIp"] == "127.0.0.1" {
						return true
					}
					t.Fatalf("session.open lacks key, session or source: %v", it)
				}
			}
		}
		return false
	})
	waitReport(t, r, "session", func(m map[string]any) bool {
		return m["deviceKeyId"] == k.keyID && m["kind"] == "SSH"
	})
}

// TestBrowserSendsALongProof: the browser sends its requester proof as one message, and a proof of the largest size the
// protocol allows reaches the target whole.
func TestBrowserSendsALongProof(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mid := uuidOf(99)
	dm := setupMachine(t, r, newClientIdentity(t, 0xa5, r.pki.roots), mid, ownerA, []byte("path-browser-006"))
	acceptTargetStreams(t, dm.sess, func(_ *controlv1.StreamHeader, s transport.Stream) {
		defer s.Close()
		if p, err := clientstream.ReadRequesterProof(s); err == nil {
			_, _ = fmt.Fprintf(s, "%d", len(p.Links[0].Payload))
		}
	})
	k := newTerminalKey(0xa6)
	liveTerminalKey(t, r, k, ownerA, mid)

	proof := func(payload int) policy.RequesterProof {
		return policy.RequesterProof{Links: []policy.Envelope{{Payload: strings.Repeat("A", payload)}}}
	}
	empty, err := policy.MarshalRequesterProof(proof(0))
	if err != nil {
		t.Fatal(err)
	}
	largest := clientstream.MaxProof - len(empty)
	for _, size := range []int{40 << 10, largest} {
		c := dialBrowser(t, r, testPortalOrigin)
		sendHello(t, c, k.keyID, k.priv, sshHeader(mid))
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := clientstream.WriteRequesterProof(c, proof(size)); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(c); err != nil || string(got) != strconv.Itoa(size) {
			t.Fatalf("a proof with %d bytes of links: the target read %q, %v", size, got, err)
		}
	}
}

// TestBrowserRefusals checks every refusal before the splice and one after it, each delivered as close code
// 4403 with the code as reason, and that no refused stream reaches the target.
func TestBrowserRefusals(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0x93, r.pki.roots)
	mid := uuidOf(93)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-002"))
	reached := make(chan struct{}, 16)
	acceptTargetStreams(t, dm.sess, func(_ *controlv1.StreamHeader, s transport.Stream) {
		reached <- struct{}{}
		_ = s.Close()
	})
	offline := uuidOf(94)
	r.feed.machineKeyItem(offline, testKey(0x94).Public().(ed25519.PublicKey), ownerA)
	now := time.Now()

	live := newTerminalKey(0x95)
	liveTerminalKey(t, r, live, ownerA, mid)
	closed := newTerminalKey(0x96)
	feedTerminalKey(r, closed, ownerA, mid, now.Add(-time.Minute), now.Add(time.Hour))
	waitTerminalKey(t, r, closed.keyID)
	revoked := newTerminalKey(0x97)
	liveTerminalKey(t, r, revoked, ownerA, mid)
	r.feed.addChange("", map[string]any{"changeKind": "device_key", "keyId": revoked.keyID, "userId": ownerA})
	disabled := newTerminalKey(0x98)
	liveTerminalKey(t, r, disabled, ownerB, mid)
	r.feed.addChange("", map[string]any{"changeKind": "user_disabled", "userId": ownerB})
	toOffline := newTerminalKey(0x99)
	liveTerminalKey(t, r, toOffline, ownerA, offline)
	expired := newTerminalKey(0x9a)
	r.dir.setTerminalKey(terminalKeyRec{
		keyID: expired.keyID, userID: ownerA, machineID: mid, pub: expired.priv.Public().(ed25519.PublicKey),
		openUntil: now.Add(-2 * time.Second), expiresAt: now.Add(-time.Second),
	}, now.Add(-time.Hour))
	waitFor(t, 5*time.Second, "revocations applied", func() bool {
		return r.dir.userDisabled(ownerB) && r.dir.requesterReason(revoked.keyID, ownerA) != ""
	})

	t.Run("origin", func(t *testing.T) {
		wantRefusal(t, dialBrowser(t, r, "https://evil.test"), refuseBrowserOrigin)
		wantRefusal(t, dialBrowser(t, r, ""), refuseBrowserOrigin)
	})
	t.Run("hello malformed", func(t *testing.T) {
		c := dialBrowser(t, r, testPortalOrigin)
		if _, err := clientstream.ReadBrowserChallenge(c); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{0, 0, 0, 3, 0xff, 0xff, 0xff}); err != nil {
			t.Fatal(err)
		}
		wantRefusal(t, c, refuseBrowserHelloInvalid)
	})
	t.Run("hello not ssh", func(t *testing.T) {
		c := dialBrowser(t, r, testPortalOrigin)
		h := sshHeader(mid)
		h.Kind = controlv1.StreamHeader_KIND_FORWARD
		sendHello(t, c, live.keyID, live.priv, h)
		wantRefusal(t, c, refuseBrowserHelloInvalid)
	})
	cases := []struct {
		name   string
		key    terminalKey
		signer ed25519.PrivateKey
		target string
		code   string
	}{
		// Unknown and revoked keys answer as a bad signature does, whatever signature they carry (PROTOCOL.md 12.8).
		{"unknown key", newTerminalKey(0x9b), testKey(0x9b), mid, refuseBrowserHelloInvalid},
		{"unknown key, bad signature", newTerminalKey(0x9b), testKey(0x9c), mid, refuseBrowserHelloInvalid},
		{"revoked key", revoked, revoked.priv, mid, refuseBrowserHelloInvalid},
		{"expired", expired, expired.priv, mid, refuseBrowserKeyExpired},
		{"open window closed", closed, closed.priv, mid, refuseBrowserKeyClosed},
		{"machine mismatch", live, live.priv, offline, refuseBrowserMachineMismatch},
		{"user disabled", disabled, disabled.priv, mid, refuseBrowserUserDisabled},
		{"target offline", toOffline, toOffline.priv, offline, refuseTargetOffline},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := dialBrowser(t, r, testPortalOrigin)
			sendHello(t, c, tc.key.keyID, tc.signer, sshHeader(tc.target))
			wantRefusal(t, c, tc.code)
			if got := counterValue(r.metrics.browserStreams, tc.code); got < 1 {
				t.Fatalf("browser refusals %s = %d", tc.code, got)
			}
		})
	}
	select {
	case <-reached:
		t.Fatal("a refused browser stream reached the target")
	default:
	}
}

// TestBrowserBadSignature checks that a hello signed by another key is refused as invalid without blocking the
// source address, which many people may share.
func TestBrowserBadSignature(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mid := uuidOf(95)
	k := newTerminalKey(0x9c)
	liveTerminalKey(t, r, k, ownerA, mid)
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, testKey(0x9d), sshHeader(mid))
	wantRefusal(t, c, refuseBrowserHelloInvalid)
	if r.adm.Blocked(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("a bad signature blocked a shared source address")
	}
}

// TestBrowserLimitPerUser checks that a user holds at most eight open browser streams.
func TestBrowserLimitPerUser(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0x9e, r.pki.roots)
	mid := uuidOf(96)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-003"))
	acceptTargetStreams(t, dm.sess, func(_ *controlv1.StreamHeader, s transport.Stream) {
		_, _ = io.Copy(io.Discard, s)
	})
	k := newTerminalKey(0x9f)
	liveTerminalKey(t, r, k, ownerA, mid)
	for i := 0; i < maxBrowserStreamsPerUser; i++ {
		sendHello(t, dialBrowser(t, r, testPortalOrigin), k.keyID, k.priv, sshHeader(mid))
	}
	waitFor(t, 5*time.Second, "eight browser streams open", func() bool {
		per, _ := r.hub.streamCounts()
		return per[mid] == maxBrowserStreamsPerUser
	})
	over := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, over, k.keyID, k.priv, sshHeader(mid))
	wantRefusal(t, over, refuseBrowserLimit)
}

// TestBrowserRevocationCutsStream checks that a device_key revocation of the terminal key from the feed ends
// an open browser stream at once, with the reason.
func TestBrowserRevocationCutsStream(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0xa1, r.pki.roots)
	mid := uuidOf(97)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-004"))
	acceptTargetStreams(t, dm.sess, echo)
	k := newTerminalKey(0xa2)
	liveTerminalKey(t, r, k, ownerA, mid)
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, k.priv, sshHeader(mid))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatalf("echo: %v", err)
	}
	_ = c.SetDeadline(time.Time{})

	start := time.Now()
	r.feed.addChange("", map[string]any{"changeKind": "device_key", "keyId": k.keyID, "userId": ownerA})
	wantRefusal(t, c, goodbyeRevoked)
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("cut took %s, budget is 2 s", elapsed)
	}
	waitFor(t, 5*time.Second, "pipe released", func() bool { return r.hub.pipeCount() == 0 })
}

// TestBrowserRightsReducedCutsAsReduced checks that a terminal key ended because its owner lost rights is cut with
// the reduced reason, the one the browser shows for a rights change.
func TestBrowserRightsReducedCutsAsReduced(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0xa3, r.pki.roots)
	mid := uuidOf(98)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-005"))
	acceptTargetStreams(t, dm.sess, echo)
	k := newTerminalKey(0xa4)
	liveTerminalKey(t, r, k, ownerA, mid)
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, k.priv, sshHeader(mid))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatalf("echo: %v", err)
	}
	_ = c.SetDeadline(time.Time{})

	r.feed.addChange("", map[string]any{"changeKind": "device_key", "keyId": k.keyID, "userId": ownerA, "reason": "rights_reduced"})
	wantRefusal(t, c, goodbyeReduced)
	waitFor(t, 5*time.Second, "pipe released", func() bool { return r.hub.pipeCount() == 0 })
}

// dialBrowserRaw opens the browser endpoint and returns the HTTP status of a refused upgrade (0 when accepted).
func dialBrowserRaw(t *testing.T, r *testRelay) (net.Conn, int) {
	t.Helper()
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	hdr := http.Header{}
	hdr.Set("Origin", testPortalOrigin)
	ws, resp, err := websocket.Dial(ctx, "ws://"+r.BrowserAddr().String()+browserPath, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if resp == nil {
			t.Fatalf("dial: %v", err)
		}
		return nil, resp.StatusCode
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	t.Cleanup(func() { _ = nc.Close() })
	return nc, 0
}

// TestBrowserPendingCaps checks the bounds on connections that have not completed their hello: a source may hold
// BrowserPendingPerSource, the endpoint BrowserPendingLimit in total, and a refused hello frees its slot.
func TestBrowserPendingCaps(t *testing.T) {
	t.Run("per source", func(t *testing.T) {
		r := startBrowserRelay(t, func(c *Config) {
			c.BrowserPendingLimit = 3
			c.BrowserPendingPerSource = 2
		})
		c1, status := dialBrowserRaw(t, r)
		if status != 0 {
			t.Fatalf("first pending connection refused: %d", status)
		}
		if _, status := dialBrowserRaw(t, r); status != 0 {
			t.Fatalf("second pending connection refused: %d", status)
		}
		if _, status := dialBrowserRaw(t, r); status != http.StatusTooManyRequests {
			t.Fatalf("third pending connection from one source: status %d, want 429", status)
		}
		if got := counterValue(r.metrics.handshakeFail, "browser_pending"); got < 1 {
			t.Fatalf("browser_pending refusals = %d", got)
		}
		// A malformed hello refuses c1, which frees its slot for the next connection.
		if _, err := c1.Write([]byte{0, 0, 0, 3, 0xff, 0xff, 0xff}); err != nil {
			t.Fatal(err)
		}
		wantRefusal(t, c1, refuseBrowserHelloInvalid)
		waitFor(t, 5*time.Second, "slot released", func() bool {
			r.browserPending.mu.Lock()
			defer r.browserPending.mu.Unlock()
			return r.browserPending.total < 2
		})
		if _, status := dialBrowserRaw(t, r); status != 0 {
			t.Fatalf("connection after a released slot refused: %d", status)
		}
	})
	t.Run("total", func(t *testing.T) {
		r := startBrowserRelay(t, func(c *Config) {
			c.BrowserPendingLimit = 2
			c.BrowserPendingPerSource = 2
		})
		_, _ = dialBrowserRaw(t, r)
		_, _ = dialBrowserRaw(t, r)
		if _, status := dialBrowserRaw(t, r); status != http.StatusTooManyRequests {
			t.Fatalf("connection over the total bound: status %d, want 429", status)
		}
	})
	t.Run("pre-hello message size", func(t *testing.T) {
		r := startBrowserRelay(t, nil)
		c, status := dialBrowserRaw(t, r)
		if status != 0 {
			t.Fatalf("refused: %d", status)
		}
		if _, err := clientstream.ReadBrowserChallenge(c); err != nil {
			t.Fatal(err)
		}
		// One message larger than a hello frame: the read limit ends the connection before any parsing.
		if _, err := c.Write(make([]byte, clientstream.MaxBrowserFrame+1024)); err != nil {
			t.Fatal(err)
		}
		if status, _ := closeOf(t, c, 5*time.Second); status == websocket.StatusNormalClosure {
			t.Fatal("an oversize hello closed normally")
		}
	})
}

// TestBrowserStreamEndsAtExpiry checks that the relay closes a browser stream when its key expires.
func TestBrowserStreamEndsAtExpiry(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mach := newClientIdentity(t, 0xa3, r.pki.roots)
	mid := uuidOf(98)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-browser-005"))
	acceptTargetStreams(t, dm.sess, echo)
	k := newTerminalKey(0xa4)
	now := time.Now()
	// RFC 3339 in the feed has whole seconds.
	feedTerminalKey(r, k, ownerA, mid, now.Add(time.Minute), now.Add(3*time.Second))
	waitTerminalKey(t, r, k.keyID)
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, k.priv, sshHeader(mid))
	wantRefusal(t, c, refuseBrowserKeyExpired)
	if time.Since(now) > 6*time.Second {
		t.Fatal("stream outlived its key by more than the test allows")
	}
}

func TestBrowserClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}
	cases := []struct {
		name, remote, xff, want string
	}{
		{"untrusted peer ignores the header", "203.0.113.5:1234", "198.51.100.1", "203.0.113.5"},
		{"trusted peer, one hop", "10.42.0.252:1234", "198.51.100.1", "198.51.100.1"},
		{"right-most untrusted hop", "10.42.0.252:1234", "1.2.3.4, 198.51.100.1, 10.42.0.9", "198.51.100.1"},
		{"no header keeps the peer", "10.42.0.252:1234", "", "10.42.0.252"},
		{"garbage is invalid", "10.42.0.252:1234", "nonsense", "invalid IP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{RemoteAddr: tc.remote, Header: http.Header{}}
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := browserClientIP(req, trusted).String(); got != tc.want {
				t.Fatalf("client IP = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestBrowserConfig(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"HSULAB_RELAY_CERT_FILE": "c", "HSULAB_RELAY_KEY_FILE": "k", "HSULAB_RELAY_FEED_URL": "http://127.0.0.1:1",
			"HSULAB_RELAY_INSECURE_INTERNAL": "true", "HSULAB_RELAY_INTERNAL_ADDR": "127.0.0.1:8443",
			"HSULAB_RELAY_METRICS_ADDR": "127.0.0.1:9100", "HSULAB_RELAY_TRAEFIK_ADDR": "127.0.0.1:8080",
		}
	}
	load := func(extra map[string]string) (Config, error) {
		env := base()
		for k, v := range extra {
			env[k] = v
		}
		return LoadConfig(func(k string) string { return env[k] })
	}
	cfg, err := load(map[string]string{
		"HSULAB_RELAY_BROWSER_ADDR": ":8090", "HSULAB_RELAY_BROWSER_ORIGINS": "https://portal.hsulab.net, http://localhost:3000",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BrowserAddr != ":8090" || strings.Join(cfg.BrowserOrigins, " ") != "https://portal.hsulab.net http://localhost:3000" {
		t.Fatalf("browser config = %q %v", cfg.BrowserAddr, cfg.BrowserOrigins)
	}
	if cfg, err := load(nil); err != nil || cfg.BrowserAddr != "" {
		t.Fatalf("default: %q %v", cfg.BrowserAddr, err)
	}
	for name, extra := range map[string]map[string]string{
		"no origins":       {"HSULAB_RELAY_BROWSER_ADDR": ":8090"},
		"origins only":     {"HSULAB_RELAY_BROWSER_ORIGINS": "https://portal.hsulab.net"},
		"origin with path": {"HSULAB_RELAY_BROWSER_ADDR": ":8090", "HSULAB_RELAY_BROWSER_ORIGINS": "https://portal.hsulab.net/"},
		"origin scheme":    {"HSULAB_RELAY_BROWSER_ADDR": ":8090", "HSULAB_RELAY_BROWSER_ORIGINS": "portal.hsulab.net"},
		"bad addr":         {"HSULAB_RELAY_BROWSER_ADDR": "8090", "HSULAB_RELAY_BROWSER_ORIGINS": "https://portal.hsulab.net"},
	} {
		if _, err := load(extra); err == nil {
			t.Errorf("%s: config accepted", name)
		}
	}
}

// TestTerminalKeyItemValidation checks that a malformed terminal_key item is dropped.
func TestTerminalKeyItemValidation(t *testing.T) {
	r := startBrowserRelay(t, nil)
	k := newTerminalKey(0xa5)
	other := newTerminalKey(0xa6)
	now := time.Now()
	r.feed.add(kindTerminalKey, uuidOf(99), map[string]any{
		"userId": ownerA, "keyId": other.keyID, // key ID of another key
		"publicKey": base64.RawURLEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey)),
		"noiseKey":  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"openUntil": now.Add(time.Minute).UTC().Format(time.RFC3339), "expiresAt": now.Add(time.Hour).UTC().Format(time.RFC3339),
	})
	feedTerminalKey(r, k, ownerA, uuidOf(99), now.Add(time.Minute), now.Add(time.Hour))
	waitTerminalKey(t, r, k.keyID)
	if _, ok := r.dir.terminalKey(other.keyID, now); ok {
		t.Fatal("item whose key ID does not match its key was stored")
	}
}

// TestBrowserRefusalsAudited checks that a refused connection is audited with its reason and source. A bad signature
// names no key: the relay does not trust a key ID it has not verified.
func TestBrowserRefusalsAudited(t *testing.T) {
	r := startBrowserRelay(t, nil)
	mid := uuidOf(99)
	k := newTerminalKey(0xa5)
	liveTerminalKey(t, r, k, ownerA, mid)
	c := dialBrowser(t, r, testPortalOrigin)
	sendHello(t, c, k.keyID, testKey(0xa6), sshHeader(mid))
	wantRefusal(t, c, refuseBrowserHelloInvalid)
	waitFor(t, 10*time.Second, "refusal audit", func() bool {
		r.uplink.flush(context.Background())
		r.feed.mu.Lock()
		defer r.feed.mu.Unlock()
		for _, body := range r.feed.posts["/internal/audit"] {
			var items []map[string]any
			if json.Unmarshal(body, &items) != nil {
				continue
			}
			for _, it := range items {
				if it["action"] == refusalAction && it["reason"] == refuseBrowserHelloInvalid && it["sourceIp"] == "127.0.0.1" && it["keyId"] == nil {
					return true
				}
			}
		}
		return false
	})
}

// TestRefusalAuditLimit checks the per-window limit of refusal audit events: the rest are counted and written as one
// aggregated item per code at the next flush.
func TestRefusalAuditLimit(t *testing.T) {
	var a refusalAudit
	now := time.Now()
	audited := 0
	for i := 0; i < browserRefusalsPerWindow+30; i++ {
		if a.admit(now, refuseBrowserOrigin) {
			audited++
		}
	}
	if audited != browserRefusalsPerWindow {
		t.Fatalf("audited %d in one window, want %d", audited, browserRefusalsPerWindow)
	}
	items := a.drain(nowString())
	if len(items) != 1 || items[0].Reason != refuseBrowserOrigin || items[0].Count != 30 || items[0].Action != refusalAction {
		t.Fatalf("aggregate %+v", items)
	}
	if len(a.drain(nowString())) != 0 {
		t.Fatal("drain did not clear the counts")
	}
	if !a.admit(now.Add(browserRefusalWindow), refuseBrowserOrigin) {
		t.Fatal("a new window did not audit again")
	}
}

// TestAuditDropIsCounted checks that an audit event over the uplink queue limit is counted, not dropped silently.
func TestAuditDropIsCounted(t *testing.T) {
	r := &Relay{metrics: newRelayMetrics(), log: slog.Default()}
	u := newUplink(r, "http://unused.invalid", nil)
	for i := 0; i < uplinkQueueLimit+3; i++ {
		u.auditEvent(auditItem{At: nowString(), Action: "session.open", Transport: browserTransport})
	}
	if got := r.metrics.uplinkDropped.Value("audit"); got != 3 {
		t.Fatalf("audit drops counted %d, want 3", got)
	}
	if len(u.auditQ) != uplinkQueueLimit {
		t.Fatalf("queue %d, want the limit", len(u.auditQ))
	}
}

// TestBrowserPendingBlockCap: many /64s of one /48 cannot fill the pending slots (audit F8), and the hello wait is
// short.
func TestBrowserPendingBlockCap(t *testing.T) {
	p := newBrowserPending(256, 8)
	held := 0
	for i := range 64 {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:7:%x::1", i))
		if _, ok := p.acquire(ip); ok {
			held++
		}
	}
	if held != browserBlockFactor*8 {
		t.Fatalf("one /48 holds %d pending slots, want %d", held, browserBlockFactor*8)
	}
	if _, ok := p.acquire(netip.MustParseAddr("2001:db8:8::1")); !ok {
		t.Fatal("another /48 was refused")
	}
	if browserHelloTimeout > 5*time.Second {
		t.Fatalf("browser hello wait %v, want at most 5 s", browserHelloTimeout)
	}
}
