// Package e2e runs connect-api's internal handler, a fake Portal bridge, the real relay and two
// daemons (built on the real pkg/transport dialer) in one process. It needs CONNECT_TEST_DATABASE_URL
// and is skipped in -short mode. The keys are fixed public test vectors; none is a real key.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/relay"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

const (
	relayHost = "relay.test"
	// waitShort bounds one wait. waitFlush covers the relay's 10 s uplink flush, which carries
	// command_result to connect-api.
	waitShort = 10 * time.Second
	waitFlush = 25 * time.Second
	maxFrame  = 1 << 20

	// relayQUICShutdownDefect marks the known relay defect above. Set it to false once fixed, and
	// the QUIC half of the restart scenario runs again.
	relayQUICShutdownDefect = false
)

// Fixed identifiers for the seeded state.
var (
	ownerA  = uuid.MustParse("0a000000-0000-4000-8000-00000000000a")
	ownerB  = uuid.MustParse("0b000000-0000-4000-8000-00000000000b")
	grantAB = uuid.MustParse("6a000000-0000-4000-8000-00000000000b")
)

// testKey derives a fixed Ed25519 test key from one seed byte.
func testKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

// fixture is the whole stack for one test: the database, connect-api's internal handler, the fake
// Portal, the relay configuration and the two daemons.
type fixture struct {
	keyA     ed25519.PrivateKey
	st       *store.Store
	feed     *httptest.Server
	cfg      relay.Config
	roots    *x509.CertPool
	machineA uuid.UUID
	machineB uuid.UUID
	daemonA  *daemon
	daemonB  *daemon
	relay    *runningRelay
	// portalPub is the Portal P1 signing key the seeded directory snapshot was signed with.
	portalPub ed25519.PublicKey
}

// runningRelay is one relay instance and the channel its Serve result arrives on.
type runningRelay struct {
	cancel context.CancelFunc
	done   chan error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st := storetest.Open(t)
	ctx := t.Context()
	keyA, keyB, deviceKey := testKey(0xE1), testKey(0xE2), testKey(0xE3)
	pubA := keyA.Public().(ed25519.PublicKey)
	pubB := keyB.Public().(ed25519.PublicKey)

	f := &fixture{st: st, keyA: keyA}
	f.machineA = seedMachine(t, st, "box-a", ownerA, pubA)
	f.machineB = seedMachine(t, st, "box-b", ownerB, pubB)

	devicePub := deviceKey.Public().(ed25519.PublicKey)
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq) VALUES ($1, 'CLI', $2, 'e2e laptop', 0)`,
		ownerB, []byte(devicePub)); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	// Owner B's machine B holds nothing; user B holds a FORWARD grant on machine A.
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version) VALUES ($1, $2, $3, ARRAY['FORWARD'], 1)`,
		grantAB, f.machineA, ownerB); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
	if err := accessview.Recompute(ctx, st.Queries(), accessview.AdminSet{}, []uuid.UUID{ownerA, ownerB}); err != nil {
		t.Fatalf("access views: %v", err)
	}

	f.portalPub = applyPortalSnapshot(t, st)

	f.feed = httptest.NewServer(internalfeed.Handler(st, slog.New(slog.NewTextHandler(io.Discard, nil))))
	t.Cleanup(f.feed.Close)

	certFile, keyFile, roots := writeTestPKI(t)
	f.roots = roots
	f.cfg = relay.Config{
		QUICAddr:             freeAddr(t, "udp"),
		TLSAddr:              freeAddr(t, "tcp"),
		TraefikAddr:          freeAddr(t, "tcp"),
		InternalAddr:         freeAddr(t, "tcp"),
		MetricsAddr:          freeAddr(t, "tcp"),
		CertFile:             certFile,
		KeyFile:              keyFile,
		FeedURL:              f.feed.URL,
		MaxStreamsPerMachine: 4096,
		// The production protective budgets (config.go DefaultConfig).
		MaxStreamsPerUserPerMachine:   256,
		MaxStreamsPerDevicePerMachine: 64,
		MaxPublicStreamsPerMachine:    256,
		ProofTimeout:                  2 * time.Second,
		ShutdownGrace:                 2 * time.Second,
		LogLevel:                      "info",
		InsecureInternal:              true,
	}

	f.daemonA = f.newDaemon(t, "box-a", keyA, f.machineA, transport.KindQUIC)
	f.daemonB = f.newDaemon(t, "box-b", keyB, f.machineB, transport.KindTCP)
	t.Cleanup(func() {
		f.daemonA.stop()
		f.daemonB.stop()
		f.stopRelay(t)
	})
	return f
}

// seedMachine inserts a machine row with a real public key, a fingerprint and a Noise key. The
// access view requires a 32-byte Noise key on every entry.
func seedMachine(t *testing.T, st *store.Store, name string, owner uuid.UUID, pub ed25519.PublicKey) uuid.UUID {
	t.Helper()
	id := uuid.New()
	sum := sha256.Sum256(pub)
	noise := bytes.Repeat([]byte{0x5a}, 32)
	if _, err := st.Pool().Exec(t.Context(),
		`INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint, noise_key)
		 VALUES ($1, $2, 'PERSONAL', $3, $4, $5, $6)`,
		id, name, owner, []byte(pub), hex.EncodeToString(sum[:]), noise); err != nil {
		t.Fatalf("seed machine %s: %v", name, err)
	}
	return id
}

// applyPortalSnapshot runs the directory client against a fake Portal P1/P2, so that the directory
// and the users exist before the relay boots. It is the same signed format as stream_test.go.
func applyPortalSnapshot(t *testing.T, st *store.Store) ed25519.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	users := []map[string]any{
		{"id": ownerA.String(), "username": "owner-a", "email": nil, "name": nil, "picture": nil, "status": "ACTIVE", "roles": []string{}, "admin": false},
		{"id": ownerB.String(), "username": "owner-b", "email": nil, "name": nil, "picture": nil, "status": "ACTIVE", "roles": []string{}, "admin": false},
	}
	body := signPortalSnapshot(t, priv, pub, 1, users)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connect-bridge/stream-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "x": policy.EncodeBase64URL(pub),
				"kid": policy.KeyIDFor(pub), "alg": "EdDSA", "use": "sig",
			}}})
		case "/api/v1/connect-bridge/stream":
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client := directory.NewClient(st, srv.URL, "token", slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatalf("directory snapshot: %v", err)
	}
	return pub
}

// signPortalSnapshot builds a P1 envelope with a canonical body and a signature over it.
func signPortalSnapshot(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, gen int64, users []map[string]any) []byte {
	t.Helper()
	members := map[string]any{
		"format": 1, "generation": gen, "keyId": policy.KeyIDFor(pub), "issuedAt": "2026-11-29T00:00:00.000Z",
		"users": users, "roles": []any{}, "revokedSessions": []any{}, "machineRoutes": []any{},
	}
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	body, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	delete(members, "issuedAt")
	noIssued, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	canonicalNoIssued, err := jcs.Canonicalize(noIssued)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonicalNoIssued)
	out, err := json.Marshal(map[string]any{
		"kind": "snapshot", "generation": gen, "digest": hex.EncodeToString(sum[:]),
		"keyId": policy.KeyIDFor(pub), "body": string(body),
		"signature": policy.EncodeBase64URL(ed25519.Sign(priv, body)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// startRelay builds and runs the relay with f.cfg. The ports never change, so a restart reconnects
// the daemons to the same addresses.
func (f *fixture) startRelay(t *testing.T) {
	t.Helper()
	r, err := relay.New(f.cfg, relayLogger())
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rr := &runningRelay{cancel: cancel, done: make(chan error, 1)}
	go func() { rr.done <- r.Serve(ctx) }()
	f.relay = rr
}

// stopRelay ends the running relay and waits for Serve to return.
func (f *fixture) stopRelay(t *testing.T) {
	t.Helper()
	rr := f.relay
	if rr == nil {
		return
	}
	f.relay = nil
	rr.cancel()
	select {
	case err := <-rr.done:
		if err != nil {
			t.Errorf("relay serve: %v", err)
		}
	case <-time.After(waitShort):
		t.Errorf("relay did not stop within %s", waitShort)
	}
}

// relayLogger discards the relay log. Set HSULAB_E2E_LOG=1 to write it to stderr when debugging.
func relayLogger() *slog.Logger {
	if os.Getenv("HSULAB_E2E_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// freeAddr returns a loopback address that was free a moment ago.
func freeAddr(t *testing.T, network string) string {
	t.Helper()
	if network == "udp" {
		pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		return addr
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// writeTestPKI writes a relay server certificate for relay.test, signed by a test CA, and returns
// the CA pool that clients trust.
func writeTestPKI(t *testing.T) (certFile, keyFile string, roots *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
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
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: relayHost},
		DNSNames: []string{relayHost}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	writePEM(t, certFile, "CERTIFICATE", leafDER)
	writePEM(t, keyFile, "PRIVATE KEY", keyDER)
	roots = x509.NewCertPool()
	roots.AddCert(caCert)
	return certFile, keyFile, roots
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// feedItemCount reads relay_feed_items_total for one feed kind from the relay's metrics endpoint.
// It is the signal that the relay has applied a feed item.
func feedItemCount(t *testing.T, metricsAddr, kind string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitShort)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+metricsAddr+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0
	}
	prefix := `relay_feed_items_total{kind="` + kind + `"}`
	for _, line := range strings.Split(string(body), "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(rest))
			if err == nil {
				return n
			}
		}
	}
	return 0
}

// queueCommand stores a pending command the way connect-api does: the machine row and a command
// feed item in one transaction.
func (f *fixture) queueCommand(t *testing.T, machine uuid.UUID, cmdID, kind string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id": cmdID, "kind": kind})
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"commandId": cmdID, "commandKind": kind}
	err = f.st.InTx(t.Context(), func(q *db.Queries) error {
		n, err := q.SetMachinePendingCommand(t.Context(), db.SetMachinePendingCommandParams{PendingCommand: raw, ID: machine})
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("machine %s not updated", machine)
		}
		_, err = store.AppendFeed(t.Context(), q, "command", &machine, payload)
		return err
	})
	if err != nil {
		t.Fatalf("queue command: %v", err)
	}
}

// pendingCommandCleared reports whether machines.pending_command is NULL for the machine.
func (f *fixture) pendingCommandCleared(t *testing.T, machine uuid.UUID) bool {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM machines WHERE id = $1 AND pending_command IS NULL`, machine).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// newDaemon returns a fake daemon with its own machine key and mTLS certificate.
func (f *fixture) newDaemon(t *testing.T, name string, key ed25519.PrivateKey, machine uuid.UUID, kind transport.Kind) *daemon {
	t.Helper()
	cert, err := transport.ClientCertificate(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &daemon{
		name:      name,
		machineID: machine,
		kind:      kind,
		target: transport.Target{
			Host:     relayHost,
			QUICAddr: f.cfg.QUICAddr,
			TCPAddr:  f.cfg.TLSAddr,
		},
		tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: f.roots},
	}
}

// daemon is a fake machine daemon. It dials the relay with the real pkg/transport client, sends
// Hello and records every control message. The loop reconnects with transport.Backoff, as a daemon
// does, so a dropped session returns on its own unless the daemon is stopped.
type daemon struct {
	name      string
	machineID uuid.UUID
	kind      transport.Kind
	target    transport.Target
	tlsConf   *tls.Config

	mu       sync.Mutex
	inbox    []*controlv1.Envelope
	sess     transport.Session
	ctrl     transport.Stream
	lastKind transport.Kind
	cancel   context.CancelFunc
	done     chan struct{}
	writeMu  sync.Mutex
}

// start runs the reconnect loop until stop. It does nothing if the daemon is already running.
func (d *daemon) start() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.cancel, d.done = cancel, done
	go func() {
		defer close(done)
		d.loop(ctx)
	}()
}

// stop ends the loop and the current session, and waits for both.
func (d *daemon) stop() {
	d.mu.Lock()
	cancel, done := d.cancel, d.done
	d.cancel, d.done = nil, nil
	d.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// drop closes the current session without a CommandResult. The loop then reconnects.
func (d *daemon) drop() {
	d.mu.Lock()
	sess := d.sess
	d.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

func (d *daemon) loop(ctx context.Context) {
	bo := &transport.Backoff{Min: 100 * time.Millisecond, Max: time.Second}
	for ctx.Err() == nil {
		began := time.Now()
		_ = d.session(ctx)
		bo.Connected(time.Since(began))
		select {
		case <-ctx.Done():
			return
		case <-time.After(bo.Next()):
		}
	}
}

// session dials once, sends Hello and reads until the session ends.
func (d *daemon) session(ctx context.Context) error {
	client := &transport.Client{TLS: d.tlsConf}
	dctx, cancel := context.WithTimeout(ctx, waitShort)
	defer cancel()
	path, err := client.DialPath(dctx, d.target, transport.DialOptions{Force: d.kind})
	if err != nil {
		return err
	}
	closePath := sync.OnceFunc(func() { _ = path.Close() })
	defer closePath()
	stop := context.AfterFunc(ctx, closePath)
	defer stop()

	ctrl, err := path.OpenStream(dctx)
	if err != nil {
		return err
	}
	pathID := make([]byte, 16)
	if _, err := rand.Read(pathID); err != nil {
		return err
	}
	// A fresh path ID per connection: the relay then treats the Hello as a new path, so the
	// pending commands and access view are sent again on every Welcome.
	hello := &controlv1.Hello{
		ProtoVersion: 1, Kind: controlv1.ClientKind_CLIENT_KIND_DAEMON, MachineId: d.machineID.String(),
		PathId: pathID, Addrs: []string{"127.0.0.1:4443"}, Transport: transportEnum(d.kind),
	}
	d.mu.Lock()
	d.sess, d.ctrl, d.lastKind = path, ctrl, path.Kind()
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.sess, d.ctrl = nil, nil
		d.mu.Unlock()
	}()
	if err := d.write(&controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: hello}}); err != nil {
		return err
	}
	for {
		var env controlv1.Envelope
		if err := readFrame(ctrl, &env); err != nil {
			return err
		}
		if ping := env.GetPing(); ping != nil {
			if err := d.write(&controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: ping.GetNonce()}}}); err != nil {
				return err
			}
		}
		d.mu.Lock()
		d.inbox = append(d.inbox, &env)
		d.mu.Unlock()
	}
}

// write sends one control message on the current control stream.
func (d *daemon) write(env *controlv1.Envelope) error {
	d.mu.Lock()
	ctrl := d.ctrl
	d.mu.Unlock()
	if ctrl == nil {
		return errors.New("daemon offline")
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return writeFrame(ctrl, env)
}

// count returns how many received messages match pred.
func (d *daemon) count(pred func(*controlv1.Envelope) bool) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, e := range d.inbox {
		if pred(e) {
			n++
		}
	}
	return n
}

// find returns the first received message that matches pred, or nil.
func (d *daemon) find(pred func(*controlv1.Envelope) bool) *controlv1.Envelope {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.inbox {
		if pred(e) {
			return e
		}
	}
	return nil
}

// waitFor returns the first message matching pred within waitShort.
func (d *daemon) waitFor(t *testing.T, what string, pred func(*controlv1.Envelope) bool) *controlv1.Envelope {
	t.Helper()
	var found *controlv1.Envelope
	eventually(t, waitShort, what, func() bool {
		found = d.find(pred)
		return found != nil
	})
	return found
}

// eventually polls cond until it holds or the timeout ends the test.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func transportEnum(k transport.Kind) controlv1.Transport {
	switch k {
	case transport.KindQUIC:
		return controlv1.Transport_TRANSPORT_QUIC
	case transport.KindTCP:
		return controlv1.Transport_TRANSPORT_TCP
	case transport.KindWS:
		return controlv1.Transport_TRANSPORT_WS
	}
	return controlv1.Transport_TRANSPORT_UNSPECIFIED
}

func isWelcome(e *controlv1.Envelope) bool { return e.GetWelcome() != nil }

// accessViewListing matches an AccessView that lists machine (and grant, when it is not empty).
func accessViewListing(machine uuid.UUID, grant string) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		av := e.GetAccessView()
		if av == nil {
			return false
		}
		for _, en := range av.GetEntries() {
			if en.GetMachineId() == machine.String() && (grant == "" || en.GetGrantId() == grant) {
				return true
			}
		}
		return false
	}
}

// isReduction matches a Reduction of the given kind.
func isReduction(kind string) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		rd := e.GetReduction()
		return rd != nil && rd.GetKind() == kind
	}
}

func isAccessView(e *controlv1.Envelope) bool { return e.GetAccessView() != nil }

func isDirectoryProof(e *controlv1.Envelope) bool { return e.GetDirectoryProof() != nil }

func isPortalKeys(e *controlv1.Envelope) bool { return e.GetPortalKeys() != nil }

// isCommand matches a Command with the given ID.
func isCommand(id string) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		c := e.GetCommand()
		return c != nil && c.GetId() == id && c.GetKind() == controlv1.CommandKind_COMMAND_KIND_RESTART
	}
}

// hasGrantRevocation matches a Revocations message that names the grant.
func hasGrantRevocation(grant string) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		rv := e.GetRevocations()
		if rv == nil {
			return false
		}
		for _, item := range rv.GetItems() {
			if item.GetKind() == "grant" && item.GetGrantId() == grant {
				return true
			}
		}
		return false
	}
}

// writeFrame writes a uint32 big-endian length and the protobuf bytes, as PROTOCOL.md 8.3 says.
func writeFrame(w io.Writer, m proto.Message) error {
	body, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	if len(body) > maxFrame {
		return errors.New("frame too large")
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err = w.Write(buf)
	return err
}

// readFrame reads one frame written by writeFrame.
func readFrame(r io.Reader, m proto.Message) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return errors.New("frame too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return proto.Unmarshal(body, m)
}

// TestRelayEndToEnd runs the scenarios in order: each builds on the state the previous one left.
func TestRelayEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e: skipped in -short mode")
	}
	f := newFixture(t)
	f.startRelay(t)

	t.Run("snapshot boot delivers welcome and owner access view", func(t *testing.T) {
		f.daemonA.start()
		f.daemonA.waitFor(t, "welcome for owner daemon", isWelcome)
		f.daemonA.waitFor(t, "access view listing owner machine", accessViewListing(f.machineA, ""))
		if got := f.daemonA.lastKind; got != transport.KindQUIC {
			t.Fatalf("owner daemon transport %q, want quic", got)
		}
	})

	t.Run("tcp only daemon reaches welcome", func(t *testing.T) {
		f.daemonB.start()
		f.daemonB.waitFor(t, "welcome for tcp daemon", isWelcome)
		if got := f.daemonB.lastKind; got != transport.KindTCP {
			t.Fatalf("tcp daemon transport %q, want tcp", got)
		}
		// User B holds the grant on machine A, so the view of machine B's owner lists machine A.
		f.daemonB.waitFor(t, "access view listing granted machine", accessViewListing(f.machineA, grantAB.String()))
	})

	t.Run("pending command is redelivered until CommandResult", func(t *testing.T) {
		f.daemonA.stop()
		cmdID := uuid.NewString()
		before := feedItemCount(t, f.cfg.MetricsAddr, "command")
		f.queueCommand(t, f.machineA, cmdID, "restart")
		eventually(t, waitShort, "relay applied the command feed item", func() bool {
			return feedItemCount(t, f.cfg.MetricsAddr, "command") > before
		})

		f.daemonA.start()
		f.daemonA.waitFor(t, "command on connect", isCommand(cmdID))

		welcomes := f.daemonA.count(isWelcome)
		commands := f.daemonA.count(isCommand(cmdID))
		f.daemonA.drop()
		eventually(t, waitShort, "reconnect welcome", func() bool {
			return f.daemonA.count(isWelcome) > welcomes
		})
		eventually(t, waitShort, "same command redelivered", func() bool {
			return f.daemonA.count(isCommand(cmdID)) > commands
		})

		if err := f.daemonA.write(f.signedReport(t, "command_result", &controlv1.CommandResult{Id: cmdID, Ok: true})); err != nil {
			t.Fatalf("send command result: %v", err)
		}
		// The relay reports command_result on its 10 s uplink flush.
		eventually(t, waitFlush, "pending_command cleared by command_result", func() bool {
			return f.pendingCommandCleared(t, f.machineA)
		})
	})

	t.Run("grant revocation reaches the holding machine", func(t *testing.T) {
		if _, err := store.AppendFeed(t.Context(), f.st.Queries(), "revocation", &f.machineA,
			map[string]any{"revocationKind": "grant", "grantId": grantAB.String()}); err != nil {
			t.Fatalf("append revocation: %v", err)
		}
		f.daemonA.waitFor(t, "revocation for the grant", hasGrantRevocation(grantAB.String()))
	})

	t.Run("reduction reaches the daemon and is replayed on welcome", func(t *testing.T) {
		ctx := t.Context()
		q := f.st.Queries()
		rid := uuid.New()
		serverTime := time.Now().UTC().Truncate(time.Second)
		seq, err := store.AppendFeed(ctx, q, "reduction", &f.machineA, map[string]any{
			"reductionId": rid.String(), "reductionKind": "disable_ssh", "target": "",
			"serverTime": serverTime.Format(time.RFC3339),
		})
		if err != nil {
			t.Fatalf("append reduction: %v", err)
		}
		if _, err := q.InsertReduction(ctx, db.InsertReductionParams{
			ID: rid, MachineID: f.machineA, Kind: "disable_ssh", Target: "", ActorUserID: ownerA,
			ServerTime: pgtype.Timestamptz{Time: serverTime, Valid: true}, FeedSeq: seq,
		}); err != nil {
			t.Fatalf("insert reduction: %v", err)
		}
		f.daemonA.waitFor(t, "reduction for disable_ssh", isReduction("disable_ssh"))

		// The reduction is replayed on every Welcome, so a reconnect brings it back.
		welcomes := f.daemonA.count(isWelcome)
		seen := f.daemonA.count(isReduction("disable_ssh"))
		f.daemonA.drop()
		eventually(t, waitShort, "reconnect welcome", func() bool { return f.daemonA.count(isWelcome) > welcomes })
		eventually(t, waitShort, "reduction replayed after welcome", func() bool {
			return f.daemonA.count(isReduction("disable_ssh")) > seen
		})
	})

	t.Run("access view request is answered with the current view", func(t *testing.T) {
		before := f.daemonA.count(isAccessView)
		if err := f.daemonA.write(&controlv1.Envelope{Body: &controlv1.Envelope_AccessViewRequest{
			AccessViewRequest: &controlv1.AccessViewRequest{},
		}}); err != nil {
			t.Fatalf("send access view request: %v", err)
		}
		eventually(t, waitShort, "access view resent", func() bool { return f.daemonA.count(isAccessView) > before })
	})

	t.Run("directory proof round trip verifies with the portal key", func(t *testing.T) {
		if err := f.daemonA.write(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProofRequest{
			DirectoryProofRequest: &controlv1.DirectoryProofRequest{},
		}}); err != nil {
			t.Fatalf("send directory proof request: %v", err)
		}
		proof := f.daemonA.waitFor(t, "directory proof", isDirectoryProof).GetDirectoryProof()
		keys := f.daemonA.waitFor(t, "portal keys", isPortalKeys).GetPortalKeys()
		if proof.GetKid() != policy.KeyIDFor(f.portalPub) {
			t.Fatalf("proof kid %q, want the portal key", proof.GetKid())
		}
		if len(proof.GetSignature()) != ed25519.SignatureSize || !ed25519.Verify(f.portalPub, proof.GetBody(), proof.GetSignature()) {
			t.Fatal("directory proof does not verify with the portal key")
		}
		if !strings.Contains(string(keys.GetJwks()), policy.KeyIDFor(f.portalPub)) {
			t.Fatal("portal key set does not list the proof's key")
		}
	})

	t.Run("account removal is queued, replayed until answered, and its result is stored", func(t *testing.T) {
		ctx := t.Context()
		q := f.st.Queries()
		rid := uuid.New()
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		if _, err := q.InsertAccountRemovalDocument(ctx, db.InsertAccountRemovalDocumentParams{
			DocumentHash: strings.Repeat("c", 64), MachineID: f.machineA, UploadedByUserID: ownerA, RemovalID: rid,
			ExpiresAt: pgtype.Timestamptz{Time: expires, Valid: true},
		}); err != nil {
			t.Fatalf("insert removal: %v", err)
		}
		env := json.RawMessage(`{"type":"hsulab.account-removal/1","payload":"cGF5bG9hZA","signatures":[]}`)
		if _, err := store.AppendFeed(ctx, q, "account_removal", &f.machineA, map[string]any{
			"removalId": rid.String(), "envelope": env, "expiresAt": expires.Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("append removal: %v", err)
		}
		f.daemonA.waitFor(t, "account removal", isAccountRemoval)

		// Not answered yet: a reconnect gets it again.
		seen := f.daemonA.count(isAccountRemoval)
		welcomes := f.daemonA.count(isWelcome)
		f.daemonA.drop()
		eventually(t, waitShort, "welcome after drop", func() bool { return f.daemonA.count(isWelcome) > welcomes })
		eventually(t, waitShort, "removal replayed", func() bool { return f.daemonA.count(isAccountRemoval) > seen })

		if err := f.daemonA.write(f.signedReport(t, "account_removal_result", &controlv1.AccountRemovalResult{RemovalId: rid.String(), Ok: true})); err != nil {
			t.Fatalf("send result: %v", err)
		}
		eventually(t, waitFlush, "removal result stored", func() bool {
			return dbText(t, f, `SELECT status FROM machine_account_removals WHERE removal_id = $1`, rid) == "succeeded"
		})
	})

	t.Run("account confirmation is relayed and its creation result is stored", func(t *testing.T) {
		ctx := t.Context()
		q := f.st.Queries()
		cid := uuid.New()
		expires := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
		if err := q.InsertAccountConfirmation(ctx, db.InsertAccountConfirmationParams{
			ID: cid, MachineID: f.machineA, UserID: ownerA, GrantID: "owner", Account: "alice", Status: "approved",
			ExpiresAt: pgtype.Timestamptz{Time: expires, Valid: true},
		}); err != nil {
			t.Fatalf("insert confirmation: %v", err)
		}
		if _, err := store.AppendFeed(ctx, q, "account_confirm", &f.machineA, map[string]any{
			"confirmationId": cid.String(), "userId": ownerA.String(), "grantId": "owner", "account": "alice",
			"expiresAt": expires.Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("append confirmation: %v", err)
		}
		f.daemonA.waitFor(t, "account create confirm", func(e *controlv1.Envelope) bool {
			c := e.GetAccountCreateConfirm()
			return c != nil && c.GetConfirmationId() == cid.String() && c.GetAccount() == "alice"
		})
		if err := f.daemonA.write(f.signedReport(t, "account_create_result", &controlv1.AccountCreateResult{ConfirmationId: cid.String(), Ok: true})); err != nil {
			t.Fatalf("send create result: %v", err)
		}
		eventually(t, waitFlush, "confirmation result stored", func() bool {
			return dbText(t, f, `SELECT status FROM machine_account_confirmations WHERE id = $1`, cid) == "created"
		})
	})

	t.Run("portal key pin is delivered and replayed on welcome", func(t *testing.T) {
		ctx := t.Context()
		env := json.RawMessage(`{"type":"hsulab.portal-key-pin/1","payload":"cGF5bG9hZA","signatures":[]}`)
		if _, err := store.AppendFeed(ctx, f.st.Queries(), "portal_key_pin", &f.machineA, map[string]any{"envelope": env}); err != nil {
			t.Fatalf("append pin: %v", err)
		}
		f.daemonA.waitFor(t, "portal key pin", func(e *controlv1.Envelope) bool { return e.GetPortalKeyPin() != nil })
		seen := f.daemonA.count(func(e *controlv1.Envelope) bool { return e.GetPortalKeyPin() != nil })
		welcomes := f.daemonA.count(isWelcome)
		f.daemonA.drop()
		eventually(t, waitShort, "welcome after drop", func() bool { return f.daemonA.count(isWelcome) > welcomes })
		eventually(t, waitShort, "pin replayed on welcome", func() bool {
			return f.daemonA.count(func(e *controlv1.Envelope) bool { return e.GetPortalKeyPin() != nil }) > seen
		})
	})

	t.Run("mount preference reaches the access view", func(t *testing.T) {
		ctx := t.Context()
		q := f.st.Queries()
		if err := q.InsertMachineService(ctx, db.InsertMachineServiceParams{
			MachineID: f.machineA, Name: "box", Protocol: "TCP", Port: 8080, PublicRoute: false,
		}); err != nil {
			t.Fatalf("insert service: %v", err)
		}
		if err := q.UpsertServiceMount(ctx, db.UpsertServiceMountParams{
			UserID: ownerA, MachineID: f.machineA, Service: "box", Enabled: false,
		}); err != nil {
			t.Fatalf("upsert mount: %v", err)
		}
		if err := accessview.Recompute(ctx, q, accessview.AdminSet{}, []uuid.UUID{ownerA}); err != nil {
			t.Fatalf("recompute: %v", err)
		}
		f.daemonA.waitFor(t, "access view with box unmounted", func(e *controlv1.Envelope) bool {
			av := e.GetAccessView()
			if av == nil {
				return false
			}
			for _, en := range av.GetEntries() {
				if en.GetMachineId() != f.machineA.String() {
					continue
				}
				for _, sv := range en.GetServices() {
					if sv.GetName() == "box" && sv.Enabled != nil && !sv.GetEnabled() {
						return true
					}
				}
			}
			return false
		})
	})

	t.Run("relay restart reconnects both daemons", func(t *testing.T) {
		welcomesA := f.daemonA.count(isWelcome)
		welcomesB := f.daemonB.count(isWelcome)
		f.stopRelay(t)
		f.startRelay(t)
		t.Run("tcp daemon", func(t *testing.T) {
			eventually(t, waitShort, "tcp daemon welcome after restart", func() bool {
				return f.daemonB.count(isWelcome) > welcomesB
			})
		})
		t.Run("quic daemon", func(t *testing.T) {
			if relayQUICShutdownDefect {
				t.Skip("defect in internal/relay/relay.go shutdown: closeListeners closes the QUIC packet " +
					"conn before goodbyeAll and closeAll, so QUIC daemons never receive Goodbye or CONNECTION_CLOSE " +
					"and reconnect only after the 60 s QUIC idle timeout (measured about 75 s)")
			}
			eventually(t, waitShort, "owner daemon welcome after restart", func() bool {
				return f.daemonA.count(isWelcome) > welcomesA
			})
		})
	})
}

// isAccountRemoval matches an AccountRemovalOut forwarded to the daemon.
func isAccountRemoval(e *controlv1.Envelope) bool { return e.GetAccountRemoval() != nil }

// dbText returns the first text column of a single-row query, or "" when there is no row.
func dbText(t *testing.T, f *fixture, query string, args ...any) string {
	t.Helper()
	var out pgtype.Text
	if err := f.st.Pool().QueryRow(t.Context(), query, args...).Scan(&out); err != nil {
		return ""
	}
	return out.String
}

// signedReport is machine A's signed hsulab.machine-report/1 frame of kind (M-5, protocol v0.11.3): the body is
// {"protobuf": base64 of the legacy control message}. The relay verifies it and forwards the canonical bytes verbatim.
func (f *fixture) signedReport(t *testing.T, kind string, msg proto.Message) *controlv1.Envelope {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"protobuf": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	pub := f.keyA.Public().(ed25519.PublicKey)
	key := policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}
	// Sequences are the millisecond clock times 1000 (JCS keeps numbers below 2^53) and rise with every call.
	seq := uint64(time.Now().UnixMilli())*1000 + e2eReportCounter.Add(1)%1000
	env, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: f.machineA.String(), Kind: kind, Seq: seq, IssuedAt: policy.NewTimestamp(time.Now()), Body: body,
	}, key, f.keyA)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return &controlv1.Envelope{Body: &controlv1.Envelope_MachineReport{MachineReport: canonical}}
}

var e2eReportCounter atomic.Uint64
