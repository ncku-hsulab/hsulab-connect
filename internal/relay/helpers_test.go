package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/hashicorp/yamux"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Public test vectors. These seeds are used only here.
func testKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

const testServerName = "relay.test"

// testPKI is a CA and a server certificate for relay.test, written to files for the relay config.
type testPKI struct {
	roots    *x509.CertPool
	certFile string
	keyFile  string
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: testServerName},
		DNSNames:     []string{testServerName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pki := &testPKI{certFile: filepath.Join(dir, "cert.pem"), keyFile: filepath.Join(dir, "key.pem")}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, pki.certFile, "CERTIFICATE", leafDER)
	writePEM(t, pki.keyFile, "PRIVATE KEY", keyDER)
	pki.roots = x509.NewCertPool()
	pki.roots.AddCert(caCert)
	return pki
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeFeed is connect-api's feed: JSON lines with seq = position + 1, and long polls that wake on
// every new item. POSTs (presence, audit, reports) are accepted and recorded.
type fakeFeed struct {
	srv   *httptest.Server
	mu    sync.Mutex
	items [][]byte
	wake  chan struct{}
	posts map[string][][]byte
	// snapshotUpTo is the sequence the snapshot reports; its items are items[:snapshotUpTo].
	snapshotUpTo int
	// feedAfter records the after= value of every feed request.
	feedAfter []uint64
	// failPolicyVersions makes the next GET /internal/policy-versions fail.
	failPolicyVersions atomic.Bool
	// views are the AccessViews GET /internal/access-views answers, by owner.
	views map[string]map[string]any
}

// setView makes item the view of its owner and appends the access_view hint, as connect-api's triggers do
// (PROTOCOL.md 12.17). It returns the hint's sequence number.
func (f *fakeFeed) setView(item map[string]any) uint64 {
	f.mu.Lock()
	if f.views == nil {
		f.views = map[string]map[string]any{}
	}
	f.views[item["ownerUserId"].(string)] = item
	f.mu.Unlock()
	return f.add("access_view", "", map[string]any{})
}

// serveViews answers GET /internal/access-views with the views set for the named owners.
func (f *fakeFeed) serveViews(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	out := []map[string]any{}
	for _, owner := range r.URL.Query()["owner"] {
		if v, ok := f.views[owner]; ok {
			out = append(out, v)
		}
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"views": out})
}

// servePolicyVersions answers GET /internal/policy-versions from the policy items, two at a time.
func (f *fakeFeed) servePolicyVersions(w http.ResponseWriter, r *http.Request) {
	if f.failPolicyVersions.CompareAndSwap(true, false) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	type policyItem struct {
		Kind      string `json:"kind"`
		MachineID string `json:"machineId"`
		Version   uint64 `json:"version"`
		Envelope  string `json:"envelope"`
	}
	out := []map[string]any{}
	f.mu.Lock()
	for _, raw := range f.items {
		var it policyItem
		if json.Unmarshal(raw, &it) == nil && it.Kind == "policy" && it.MachineID == r.URL.Query().Get("machine") && it.Version > after && len(out) < 2 {
			out = append(out, map[string]any{"version": it.Version, "envelope": it.Envelope})
		}
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"versions": out})
}

// serveSnapshot answers GET /internal/snapshot with the first snapshotUpTo items.
func (f *fakeFeed) serveSnapshot(w http.ResponseWriter) {
	f.mu.Lock()
	n := f.snapshotUpTo
	items := make([]json.RawMessage, 0, n)
	for _, it := range f.items[:n] {
		items = append(items, it)
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"seq": n, "items": items})
}

// feedRequests returns the after= values seen so far.
func (f *fakeFeed) feedRequests() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.feedAfter...)
}

func newFakeFeed(t *testing.T) *fakeFeed {
	t.Helper()
	f := &fakeFeed{wake: make(chan struct{})}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeFeed) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/internal/snapshot" {
		f.serveSnapshot(w)
		return
	}
	if r.URL.Path == "/internal/access-views" {
		f.serveViews(w, r)
		return
	}
	if r.URL.Path == "/internal/policy-versions" {
		f.servePolicyVersions(w, r)
		return
	}
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		if f.posts == nil {
			f.posts = make(map[string][][]byte)
		}
		f.posts[r.URL.Path] = append(f.posts[r.URL.Path], body)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	f.mu.Lock()
	f.feedAfter = append(f.feedAfter, after)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-ndjson")
	flusher, _ := w.(http.Flusher)
	idx := int(after)
	for {
		f.mu.Lock()
		if idx > len(f.items) {
			idx = len(f.items)
		}
		pending := append([][]byte(nil), f.items[idx:]...)
		idx = len(f.items)
		wake := f.wake
		f.mu.Unlock()
		for _, it := range pending {
			_, _ = w.Write(it)
			_, _ = w.Write([]byte("\n"))
		}
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-wake:
		}
	}
}

// addChange appends an access change item (PROTOCOL.md 12.15). It supplies the change ID and the server time that the
// relay requires; the payload names the change kind (changeKind) and what it applies to.
func (f *fakeFeed) addChange(machineID string, payload map[string]any) uint64 {
	if _, ok := payload["changeId"]; !ok {
		payload["changeId"] = uuid.NewString()
	}
	if _, ok := payload["serverTime"]; !ok {
		payload["serverTime"] = time.Now().UTC().Format(time.RFC3339)
	}
	return f.add("access_change", machineID, payload)
}

// add appends one item and returns its sequence number.
func (f *fakeFeed) add(kind, machineID string, payload map[string]any) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	seq := uint64(len(f.items) + 1)
	// Same order as connect-api's feedLine: payload fields first, then seq, kind and machineId, so
	// that a payload "kind" can never replace the feed kind.
	item := make(map[string]any, len(payload)+3)
	for k, v := range payload {
		item[k] = v
	}
	item["seq"] = seq
	item["kind"] = kind
	if machineID != "" {
		item["machineId"] = machineID
	}
	raw, err := json.Marshal(item)
	if err != nil {
		panic(err)
	}
	f.items = append(f.items, raw)
	close(f.wake)
	f.wake = make(chan struct{})
	return seq
}

// machineKeyItem enrolls a machine key owned by owner.
func (f *fakeFeed) machineKeyItem(machineID string, pub ed25519.PublicKey, owner string) {
	f.add("machine_key", machineID, map[string]any{
		"keyId": transport.KeyID(pub), "publicKey": base64.RawURLEncoding.EncodeToString(pub), "ownerUserId": owner,
	})
}

// deviceItem adds an active CLI device key to a user's chain.
func (f *fakeFeed) deviceItem(userID string, pub ed25519.PublicKey) {
	f.add("user_chain", "", map[string]any{
		"userId": userID, "keyId": transport.KeyID(pub), "publicKey": base64.RawURLEncoding.EncodeToString(pub),
		"kind": "ed25519", "revoked": false,
	})
}

// policyItem publishes a machine policy with the given services and returns its feed seq. The envelope has no
// signatures: the relay reads services only, and the daemon verifies.
func (f *fakeFeed) policyItem(machineID string, version uint64, services ...map[string]any) uint64 {
	doc := map[string]any{
		"type": "hsulab.machine-policy/1", "machineId": machineID, "version": version,
		"services": services, "grants": []any{},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	env, err := json.Marshal(map[string]any{
		"payload":    base64.RawURLEncoding.EncodeToString(raw),
		"signatures": []any{},
	})
	if err != nil {
		panic(err)
	}
	return f.add("policy", machineID, map[string]any{
		"version": version, "headHash": fmt.Sprintf("head-%d", version), "envelope": string(env),
	})
}

// testRelay is a relay running on loopback ports.
type testRelay struct {
	*Relay
	feed   *fakeFeed
	pki    *testPKI
	cancel context.CancelFunc
	done   chan error
}

// startRelay builds, starts and registers the cleanup of a relay. mutate may adjust the config.
func startRelay(t *testing.T, mutate func(*Config)) *testRelay {
	t.Helper()
	return startRelayOn(t, newFakeFeed(t), mutate)
}

// startRelayOn is startRelay with a feed the test has already filled, for snapshot boots.
func startRelayOn(t *testing.T, feed *fakeFeed, mutate func(*Config)) *testRelay {
	t.Helper()
	pki := newTestPKI(t)
	cfg := Config{
		QUICAddr:                      "127.0.0.1:0",
		TLSAddr:                       "127.0.0.1:0",
		TraefikAddr:                   "127.0.0.1:0",
		InternalAddr:                  "127.0.0.1:0",
		MetricsAddr:                   "127.0.0.1:0",
		CertFile:                      pki.certFile,
		KeyFile:                       pki.keyFile,
		FeedURL:                       feed.srv.URL,
		MaxStreamsPerMachine:          4096,
		MaxStreamsPerUserPerMachine:   256,
		MaxStreamsPerDevicePerMachine: 64,
		MaxPublicStreamsPerMachine:    256,
		ProofTimeout:                  2 * time.Second,
		ShutdownGrace:                 2 * time.Second,
		LogLevel:                      "debug",
		InsecureInternal:              true,
	}
	base := time.Now()
	var ticks atomic.Int64
	cfg.admissionClock = func() time.Time { return base.Add(time.Duration(ticks.Add(1)) * time.Second) }
	if mutate != nil {
		mutate(&cfg)
	}
	tl := &testLog{t: t}
	// Registered first, so it runs last: a carrier goroutine that logs after Serve returned writes nowhere instead of
	// panicking with "Log in goroutine after the test has completed".
	t.Cleanup(tl.close)
	log := slog.New(slog.NewTextHandler(tl, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r, err := New(cfg, log)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tr := &testRelay{Relay: r, feed: feed, pki: pki, cancel: cancel, done: make(chan error, 1)}
	go func() { tr.done <- r.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-tr.done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("relay did not stop")
		}
	})
	return tr
}

// testLog sends relay log lines to the test log until the test ends.
type testLog struct {
	mu     sync.Mutex
	t      *testing.T
	closed bool
}

func (l *testLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.t.Log(string(bytes.TrimRight(p, "\n")))
	}
	return len(p), nil
}

func (l *testLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
}

// waitFor polls cond until it holds or the timeout ends the test.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// testClientIdentity is a daemon or CLI key with its mTLS certificate.
type testClientIdentity struct {
	key   ed25519.PrivateKey
	keyID string
	cert  tls.Certificate
	roots *x509.CertPool
}

func newClientIdentity(t *testing.T, seed byte, roots *x509.CertPool) testClientIdentity {
	t.Helper()
	key := testKey(seed)
	cert, err := transport.ClientCertificate(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return testClientIdentity{key: key, keyID: transport.KeyID(key.Public().(ed25519.PublicKey)), cert: cert, roots: roots}
}

// dial connects to the relay over one transport only, so that a test controls the carriers.
func (id testClientIdentity) dial(t *testing.T, r *testRelay, kind transport.Kind) transport.Session {
	t.Helper()
	c := &transport.Client{TLS: &tls.Config{Certificates: []tls.Certificate{id.cert}, RootCAs: id.roots}}
	target := transport.Target{Host: testServerName, QUICAddr: r.QUICAddr().String(), TCPAddr: r.TLSAddr().String()}
	if kind == transport.KindWS {
		target.WSURL = "wss://" + r.TLSAddr().String() + transport.WebSocketPath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path, err := c.DialPath(ctx, target, transport.DialOptions{Force: kind})
	if err != nil {
		t.Fatalf("dial %s: %v", kind, err)
	}
	t.Cleanup(func() { _ = path.Close() })
	return path
}

// inbox reads control frames of one stream into a channel. The channel closes when the stream ends.
type inbox struct {
	s  transport.Stream
	ch chan *controlv1.Envelope
}

func newInbox(s transport.Stream) *inbox {
	in := &inbox{s: s, ch: make(chan *controlv1.Envelope, 512)}
	go func() {
		defer close(in.ch)
		for {
			var env controlv1.Envelope
			if err := readFrame(s, &env, maxFrameBytes); err != nil {
				return
			}
			in.ch <- &env
		}
	}()
	return in
}

// wait returns the first message that matches, or nil after the timeout. It fails when the stream
// ends first only if closeOK is false.
func (in *inbox) wait(timeout time.Duration, match func(*controlv1.Envelope) bool) *controlv1.Envelope {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case env, ok := <-in.ch:
			if !ok {
				return nil
			}
			if match(env) {
				return env
			}
		case <-deadline.C:
			return nil
		}
	}
}

// closed waits until the stream ends and reports whether that happened within timeout.
func (in *inbox) closed(timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case _, ok := <-in.ch:
			if !ok {
				return true
			}
		case <-deadline.C:
			return false
		}
	}
}

func isWelcome(env *controlv1.Envelope) bool { return env.GetWelcome() != nil }

func goodbyeReason(env *controlv1.Envelope) (string, bool) {
	if g := env.GetGoodbye(); g != nil {
		return g.GetReason(), true
	}
	return "", false
}

// openControl opens the control stream (the first stream of a session) and sends Hello.
func openControl(t *testing.T, sess transport.Session, hello *controlv1.Hello) (*inbox, transport.Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := sess.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open control: %v", err)
	}
	if hello.GetProtoVersion() == 0 {
		hello.ProtoVersion = 1
	}
	if err := writeFrame(s, &controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: hello}}); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	return newInbox(s), s
}

// daemonHello builds a Hello for a daemon of machineID on pathID.
func daemonHello(machineID string, pathID []byte, resume bool) *controlv1.Hello {
	return &controlv1.Hello{
		ProtoVersion: 1, Kind: controlv1.ClientKind_CLIENT_KIND_DAEMON, MachineId: machineID,
		PathId: pathID, Resume: resume, Addrs: []string{"10.0.0.5:4443"}, Transport: controlv1.Transport_TRANSPORT_QUIC,
	}
}

// cliHello builds a Hello for a CLI.
func cliHello() *controlv1.Hello {
	return &controlv1.Hello{ProtoVersion: 1, Kind: controlv1.ClientKind_CLIENT_KIND_CLI, Transport: controlv1.Transport_TRANSPORT_QUIC}
}

// newStreamHeader is a request header written by a CLI.
func newStreamHeader(kind controlv1.StreamHeader_Kind, machineID, service, grantID string, port uint32) *controlv1.StreamHeader {
	return &controlv1.StreamHeader{Kind: kind, TargetMachineId: machineID, Service: service, GrantId: grantID, Port: port}
}

// acceptTargetStreams serves streams that the relay opens toward a daemon. handle gets each header
// and the stream; the default echoes bytes.
func acceptTargetStreams(t *testing.T, sess transport.Session, handle func(*controlv1.StreamHeader, transport.Stream)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			s, err := sess.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				_ = s.SetDeadline(time.Now().Add(5 * time.Second))
				var h controlv1.StreamHeader
				if err := readFrame(s, &h, maxHeaderBytes); err != nil {
					_ = s.Close()
					return
				}
				_ = s.SetDeadline(time.Time{})
				handle(&h, s)
			}()
		}
	}()
}

// echo copies bytes back to the peer until it half-closes.
func echo(_ *controlv1.StreamHeader, s transport.Stream) {
	_, _ = io.Copy(s, s)
	_ = s.CloseWrite()
}

// readFull reads exactly n bytes with a deadline.
func readFull(t *testing.T, s transport.Stream, n int, timeout time.Duration) []byte {
	t.Helper()
	_ = s.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, n)
	if _, err := io.ReadFull(s, buf); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	_ = s.SetDeadline(time.Time{})
	return buf
}

// timeoutCtx returns a background context with a timeout, for requests in tests.
func timeoutCtx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// daemon is a fake machine daemon: its session, its control stream (writer) and the inbox that reads
// what the relay sends on it.
type daemon struct {
	sess      transport.Session
	ctrl      transport.Stream
	in        *inbox
	machineID string
}

// send writes one control message as the daemon would.
func (d *daemon) send(t *testing.T, env *controlv1.Envelope) {
	t.Helper()
	if err := writeFrame(d.ctrl, env); err != nil {
		t.Fatalf("daemon send: %v", err)
	}
}

// carriersOf counts the carriers of a machine on the relay.
func carriersOf(r *Relay, machineID string) int {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	ms, ok := r.hub.machines[machineID]
	if !ok {
		return 0
	}
	return len(ms.carriers)
}

// wsSession is a WebSocket carrier for tests. The transport package's own WebSocket dialer offers
// the hsulab-connect/1 ALPN on the WebSocket path, so tests dial with http/1.1 directly, as the
// relay's WebSocket path requires.
type wsSession struct{ s *yamux.Session }

func (w wsSession) Kind() transport.Kind { return transport.KindWS }

func (w wsSession) OpenStream(ctx context.Context) (transport.Stream, error) {
	st, err := w.s.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = ctx
	return yamuxStream{st}, nil
}

func (w wsSession) AcceptStream(ctx context.Context) (transport.Stream, error) {
	st, err := w.s.AcceptStreamWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return yamuxStream{st}, nil
}

func (w wsSession) PeerKeyID() string { return "" }

// RemoteAddr is zero: the test client is the dialing side.
func (w wsSession) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }

func (w wsSession) Done() <-chan struct{} { return w.s.CloseChan() }

func (w wsSession) Close() error { return w.s.Close() }

// yamuxStream adapts a yamux stream to transport.Stream.
type yamuxStream struct{ *yamux.Stream }

func (s yamuxStream) CloseWrite() error { return s.Close() }

// dialWS connects a daemon over WebSocket on the TLS port, with ALPN http/1.1.
func dialWS(t *testing.T, r *testRelay, id testClientIdentity) transport.Session {
	t.Helper()
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{id.cert},
		RootCAs:      id.roots,
		ServerName:   testServerName,
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS13,
	}}}
	ctx, cancel := timeoutCtx(10 * time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, "wss://"+r.TLSAddr().String()+transport.WebSocketPath, &websocket.DialOptions{
		HTTPClient:      httpClient,
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	sess, err := yamux.Client(websocket.NetConn(context.Background(), conn, websocket.MessageBinary), yamux.DefaultConfig())
	if err != nil {
		t.Fatalf("yamux client: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return wsSession{sess}
}

// waitMachineKnown waits until the relay applied a machine key from the feed.
func waitMachineKnown(t *testing.T, r *testRelay, machineID, keyID string) {
	t.Helper()
	waitFor(t, 5*time.Second, "machine key applied", func() bool {
		id, ok := r.dir.identifyMachine(keyID)
		return ok && id.id == machineID
	})
}

// waitDeviceKnown waits until the relay applied a CLI device key from the feed.
func waitDeviceKnown(t *testing.T, r *testRelay, keyID string) {
	t.Helper()
	waitFor(t, 5*time.Second, "device key applied", func() bool {
		_, _, ok := r.dir.identifyDevice(keyID)
		return ok
	})
}

// reportFrame wraps one report message in its plain control frame (PROTOCOL.md 8.9). The frame needs no signature: the
// machine connection it is sent on authenticates it.
func reportFrame(t *testing.T, msg proto.Message) *controlv1.Envelope {
	t.Helper()
	switch m := msg.(type) {
	case *controlv1.Hello:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: m}}
	case *controlv1.Inventory:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Inventory{Inventory: m}}
	case *controlv1.Metrics:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Metrics{Metrics: m}}
	case *controlv1.RouteState:
		return &controlv1.Envelope{Body: &controlv1.Envelope_RouteState{RouteState: m}}
	case *controlv1.CommandResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_CommandResult{CommandResult: m}}
	case *controlv1.PolicyResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_PolicyResult{PolicyResult: m}}
	case *controlv1.LocalAccounts:
		return &controlv1.Envelope{Body: &controlv1.Envelope_LocalAccounts{LocalAccounts: m}}
	case *controlv1.AccountRemovalResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_AccountRemovalResult{AccountRemovalResult: m}}
	case *controlv1.AccountCreateResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_AccountCreateResult{AccountCreateResult: m}}
	case *controlv1.SshdStatus:
		return &controlv1.Envelope{Body: &controlv1.Envelope_SshdStatus{SshdStatus: m}}
	}
	t.Fatalf("%T is not a report frame", msg)
	return nil
}
