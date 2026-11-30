package transportserver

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
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// Public test vectors. These seeds are fixed and not used anywhere else.
var (
	testClientSeed = bytes.Repeat([]byte{0x11}, ed25519.SeedSize)
	testOtherSeed  = bytes.Repeat([]byte{0x22}, ed25519.SeedSize)
)

const testServerName = "relay.test"

// fakeClock is a settable clock for admission tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// testRelay is an in-process relay with QUIC, TCP and WebSocket listeners. Every accepted
// stream is echoed back.
type testRelay struct {
	t           *testing.T
	serverCert  tls.Certificate
	adm         *Admission
	clock       *fakeClock
	roots       *x509.CertPool
	clientCert  tls.Certificate
	clientKeyID string
	verify      PeerVerifier
	target      transport.Target

	sessMu   sync.Mutex
	sessions []transport.Session
	accepted chan transport.Session
}

// newTestRelay starts the relay. The admission guard runs on a fake clock with a raised rate, so
// that tests can dial often without tripping the per-IP limit.
func newTestRelay(t *testing.T) *testRelay {
	t.Helper()
	serverCert, roots := newServerCertificate(t)
	clientKey := ed25519.NewKeyFromSeed(testClientSeed)
	clientCert, err := transport.ClientCertificate(clientKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clientKeyID := transport.KeyID(clientKey.Public().(ed25519.PublicKey))
	clock := newFakeClock()
	adm := NewAdmission(clock.Now)
	adm.rate = 1000
	adm.burst = 1000
	r := &testRelay{
		t:           t,
		serverCert:  serverCert,
		adm:         adm,
		clock:       clock,
		roots:       roots,
		clientCert:  clientCert,
		clientKeyID: clientKeyID,
		accepted:    make(chan transport.Session, 64),
	}
	r.verify = func(keyID string) error {
		if keyID != clientKeyID {
			return ErrPeerRejected
		}
		return nil
	}

	pc := listenUDP(t, "127.0.0.1:0")
	ql, err := ListenQUIC(pc, serverCert, r.verify, adm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ql.Close() })
	r.serve(ql)

	tln := listenTCP(t, "127.0.0.1:0")
	tl, err := ListenTCP(tln, serverCert, r.verify, adm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	r.serve(tl)

	httpLn := listenTCP(t, "127.0.0.1:0")
	wl, err := NewWSListener(httpLn.Addr(), adm, r.verify, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(transport.WebSocketPath, wl)
	srv := &http.Server{Handler: mux, TLSConfig: wsServerTLSConfig(serverCert)}
	go func() { _ = srv.ServeTLS(httpLn, "", "") }()
	t.Cleanup(func() {
		_ = wl.Close()
		_ = srv.Close()
	})
	r.serve(wl)

	r.target = transport.Target{
		Host:     testServerName,
		QUICAddr: pc.LocalAddr().String(),
		TCPAddr:  tln.Addr().String(),
		WSURL:    "wss://" + httpLn.Addr().String() + transport.WebSocketPath,
	}
	t.Cleanup(r.closeSessions)
	return r
}

// serve accepts sessions from l until l is closed, and echoes the streams of each session.
func (r *testRelay) serve(l Listener) {
	go func() {
		for {
			s, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			r.sessMu.Lock()
			r.sessions = append(r.sessions, s)
			r.sessMu.Unlock()
			select {
			case r.accepted <- s:
			default:
			}
			go echoStreams(s)
		}
	}()
}

func echoStreams(s transport.Session) {
	for {
		st, err := s.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(st, st)
			_ = st.Close()
		}()
	}
}

func (r *testRelay) closeSessions() {
	r.sessMu.Lock()
	defer r.sessMu.Unlock()
	for _, s := range r.sessions {
		_ = s.Close()
	}
}

// client returns a transport.Client that trusts the relay's test root and presents the test device key.
func (r *testRelay) client() *transport.Client {
	return &transport.Client{TLS: &tls.Config{
		Certificates: []tls.Certificate{r.clientCert},
		RootCAs:      r.roots,
	}}
}

// wrongClientTLS presents a certificate for a key the relay does not know.
func (r *testRelay) wrongClientTLS(t *testing.T) *tls.Config {
	t.Helper()
	other := ed25519.NewKeyFromSeed(testOtherSeed)
	cert, err := transport.ClientCertificate(other, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: r.roots}
}

// silentUDP is a UDP address that accepts packets and never answers, as a firewall that
// silently drops QUIC would look.
func silentUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	return listenUDP(t, "127.0.0.1:0").(*net.UDPConn)
}

// blackholeTCP is a TCP address whose handshake completes in the kernel but never gets TLS
// bytes back, as a middlebox that swallows the connection would look.
func blackholeTCP(t *testing.T) string {
	t.Helper()
	return listenTCP(t, "127.0.0.1:0").Addr().String()
}

// refusedTCP is a TCP address with nothing listening, so connections are refused at once.
func refusedTCP(t *testing.T) string {
	t.Helper()
	ln := listenTCP(t, "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// newServerCertificate makes a throwaway WebPKI test CA and a leaf for testServerName.
func newServerCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hsulab-connect test CA"},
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, pool
}

// listenTCP and listenUDP bind a loopback socket for a test and close it at cleanup.
func listenTCP(t *testing.T, addr string) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func listenUDP(t *testing.T, addr string) net.PacketConn {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// memoryForTest returns an empty file-backed path memory in a temporary directory.
func memoryForTest(t *testing.T) *transport.FilePathMemory {
	t.Helper()
	m, err := transport.OpenPathMemory(t.TempDir() + "/path-memory.json")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// waitFor polls cond for up to d.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// exchange writes msg on st, half-closes, and reads the echo back.
func exchange(t *testing.T, st transport.Stream, msg []byte) []byte {
	t.Helper()
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	return got
}

// networkKeyOf is the path-memory key the client uses for target: the NetworkKey hook when set,
// otherwise the local network key of the TCP address.
func networkKeyOf(c *transport.Client, ctx context.Context, target transport.Target) string {
	if c.NetworkKey != nil {
		return c.NetworkKey(target)
	}
	key, err := transport.LocalNetworkKey(ctx, target.TCPAddr)
	if err != nil {
		return ""
	}
	return key
}
