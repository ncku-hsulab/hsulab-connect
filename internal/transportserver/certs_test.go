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
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// writeTestPair writes a throwaway self-signed certificate and its key as PEM, the way
// cert-manager lays out tls.crt and tls.key. The serial identifies the pair. The files live in
// the test's temporary directory and are never committed.
func writeTestPair(t *testing.T, certPath, keyPath string, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: testServerName},
		DNSNames:     []string{testServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return der
}

// touchAhead moves the files' modification time forward, so that a rewrite is seen as a change
// even on a filesystem with coarse timestamps.
func touchAhead(t *testing.T, paths ...string) {
	t.Helper()
	at := time.Now().Add(time.Minute)
	for _, p := range paths {
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// servedLeaf returns the leaf the reloader currently serves.
func servedLeaf(t *testing.T, r *CertReloader) []byte {
	t.Helper()
	cert, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return cert.Certificate[0]
}

func TestCertReloaderPicksUpRewrittenFiles(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	first := writeTestPair(t, certPath, keyPath, 1)

	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(servedLeaf(t, r), first) {
		t.Fatal("initial certificate not served")
	}
	if changed, err := r.Reload(); err != nil || changed {
		t.Fatalf("unchanged files reported changed=%v err=%v", changed, err)
	}

	second := writeTestPair(t, certPath, keyPath, 2)
	touchAhead(t, certPath, keyPath)
	changed, err := r.Reload()
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("rewritten files were not picked up")
	}
	if !bytes.Equal(servedLeaf(t, r), second) {
		t.Fatal("reloaded certificate not served")
	}
}

func TestCertReloaderIgnoresTouchWithSameContent(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	first := writeTestPair(t, certPath, keyPath, 7)
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	touchAhead(t, certPath, keyPath)
	if changed, err := r.Reload(); err != nil || changed {
		t.Fatalf("same bytes reported changed=%v err=%v", changed, err)
	}
	if !bytes.Equal(servedLeaf(t, r), first) {
		t.Fatal("served certificate changed without new content")
	}
}

func TestCertReloaderKeepsLastGoodCertificateOnFailure(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	good := writeTestPair(t, certPath, keyPath, 11)
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// A half-written rotation: the new certificate is there, the key is not valid yet.
	writeTestPair(t, certPath, filepath.Join(dir, "other.key"), 12)
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	touchAhead(t, certPath, keyPath)
	changed, err := r.Reload()
	if err == nil || changed {
		t.Fatalf("broken pair accepted: changed=%v err=%v", changed, err)
	}
	if !bytes.Equal(servedLeaf(t, r), good) {
		t.Fatal("last good certificate was dropped after a failed reload")
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("reload error contains key material: %v", err)
	}

	// The next good write is picked up, because the failed attempt did not store its signature.
	fixed := writeTestPair(t, certPath, keyPath, 13)
	touchAhead(t, certPath, keyPath)
	if changed, err := r.Reload(); err != nil || !changed {
		t.Fatalf("repaired pair not picked up: changed=%v err=%v", changed, err)
	}
	if !bytes.Equal(servedLeaf(t, r), fixed) {
		t.Fatal("repaired certificate not served")
	}
}

func TestNewCertReloaderRejectsMissingFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewCertReloader(filepath.Join(dir, "nope.crt"), filepath.Join(dir, "nope.key")); err == nil {
		t.Fatal("missing files were accepted")
	}
}

func TestCertReloaderWatchReloadsInBackground(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeTestPair(t, certPath, keyPath, 21)
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		r.Watch(ctx, 10*time.Millisecond, nil)
		close(done)
	}()

	second := writeTestPair(t, certPath, keyPath, 22)
	touchAhead(t, certPath, keyPath)
	waitFor(t, 5*time.Second, "watch to reload the rewritten certificate", func() bool {
		return bytes.Equal(servedLeaf(t, r), second)
	})
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not return after its context ended")
	}
}

// TestServerTLSConfigServesReloadedCertificate runs the relay's real server TLS configuration
// (serverTLSConfig) over a TCP listener and checks that a new handshake gets the reloaded leaf.
func TestServerTLSConfigServesReloadedCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	first := writeTestPair(t, certPath, keyPath, 31)
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLSConfig(r.GetCertificate))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).HandshakeContext(t.Context())
			_ = c.Close()
		}
	}()

	dialLeaf := func() []byte {
		t.Helper()
		conn, err := (&tls.Dialer{Config: &tls.Config{
			ServerName:   testServerName,
			RootCAs:      leafPool(t, certPath),
			Certificates: []tls.Certificate{mustClientCert(t)},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{transport.ALPN},
		}}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw
	}

	if !bytes.Equal(dialLeaf(), first) {
		t.Fatal("initial handshake did not present the initial certificate")
	}
	second := writeTestPair(t, certPath, keyPath, 32)
	touchAhead(t, certPath, keyPath)
	if _, err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dialLeaf(), second) {
		t.Fatal("handshake after reload did not present the new certificate")
	}
}

// leafPool trusts the certificate that the reloader currently serves. Each test pair is
// self-signed, so the leaf itself is the trust anchor.
func leafPool(t *testing.T, certPath string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}

// mustClientCert is a client certificate for the relay side; the server does not chain-verify it.
func mustClientCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := transport.ClientCertificate(ed25519.NewKeyFromSeed(testClientSeed), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestWebSocketDialOffersHTTP1ALPN checks the ClientHello of the WebSocket dial: the client must
// offer http/1.1 even when the caller's TLS configuration offers hsulab-connect/1.
func TestWebSocketDialOffersHTTP1ALPN(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeTestPair(t, certPath, keyPath, 41)
	r, err := NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	offered := make(chan []string, 4)
	srvConf := serverTLSConfig(r.GetCertificate)
	srvConf.NextProtos = []string{"http/1.1", transport.ALPN}
	srvConf.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		offered <- append([]string(nil), h.SupportedProtos...)
		return nil, nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvConf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).HandshakeContext(t.Context()) // the ClientHello is recorded by GetConfigForClient
			_ = c.Close()
		}
	}()

	clientConf := &tls.Config{
		RootCAs:      leafPool(t, certPath),
		Certificates: []tls.Certificate{mustClientCert(t)},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{transport.ALPN},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := transport.Target{Host: testServerName, WSURL: "wss://" + ln.Addr().String() + transport.WebSocketPath}
	// The upgrade fails against this stub server; only the ClientHello matters here.
	_, _ = (&transport.Client{}).Dial(ctx, target, transport.DialOptions{Force: transport.KindWS, TLSConfig: clientConf})

	select {
	case got := <-offered:
		if len(got) != 1 || got[0] != "http/1.1" {
			t.Fatalf("WebSocket ClientHello offered transport.ALPN %v, want [http/1.1]", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello reached the stub server")
	}
}
