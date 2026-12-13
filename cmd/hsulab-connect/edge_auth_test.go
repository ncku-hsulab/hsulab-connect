package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

// Each client gets an independent CA. Build the same verified chain a TLS
// listener supplies, without network listeners, Portal calls or a database.
func edgeTestClient(t *testing.T, name string) (*x509.CertPool, *tls.ConnectionState) {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(template, issuer *x509.Certificate, pub ed25519.PublicKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, pub, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	roots := x509.NewCertPool()
	ca := issue(root, root, caPublic)
	roots.AddCert(ca)
	client, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, client)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	return roots, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
}

func TestSeparateEdgeClients(t *testing.T) {
	relayCA, relay := edgeTestClient(t, "relay")
	edgeCA, edge := edgeTestClient(t, "edge")
	_, foreign := edgeTestClient(t, "foreign")
	relayMux := internalfeed.Handler(nil, slog.Default())
	edgeMux := internalfeed.EdgeHandler(nil, slog.Default(), nil)
	h := separateEdgeClients(relayCA, edgeCA, relayMux, edgeMux)
	check := func(handler http.Handler, state *tls.ConnectionState, method, path string, want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		req.TLS = state
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.Code, want)
		}
	}
	// Invalid query parameters reach route validation without touching
	// storage. An absent route on the opposite mux must give 404 instead.
	const feed = "/internal/feed?after=-1"
	const state = "/internal/edge-state"
	check(h, relay, http.MethodGet, feed, http.StatusBadRequest)
	check(h, edge, http.MethodGet, state, http.StatusBadRequest)
	check(h, relay, http.MethodGet, state, http.StatusNotFound)
	for _, path := range []string{feed, "/internal/snapshot", "/internal/directory-proof", "/internal/access-views", "/internal/mesh-view", "/internal/mesh-edge-view"} {
		check(h, edge, http.MethodGet, path, http.StatusNotFound)
	}
	for _, path := range []string{"/internal/presence", "/internal/reports"} {
		check(h, edge, http.MethodPost, path, http.StatusNotFound)
	}
	for _, missing := range []*tls.ConnectionState{nil, {}, {PeerCertificates: edge.PeerCertificates}, {VerifiedChains: relay.VerifiedChains}, foreign} {
		check(h, missing, http.MethodGet, state, http.StatusForbidden)
		check(h, missing, http.MethodGet, feed, http.StatusForbidden)
	}
	// A missing trust pool must never fall back to the system CA set.
	check(separateEdgeClients(nil, edgeCA, relayMux, edgeMux), edge, http.MethodGet, state, http.StatusForbidden)
	check(separateEdgeClients(relayCA, nil, relayMux, edgeMux), relay, http.MethodGet, feed, http.StatusForbidden)
	// A configuration error trusting the edge CA on both sides must not
	// select either handler, even when a single verified chain was supplied.
	overlap := relayCA.Clone()
	overlap.AddCert(edge.VerifiedChains[0][1])
	ambiguous := separateEdgeClients(overlap, edgeCA, relayMux, edgeMux)
	check(ambiguous, edge, http.MethodGet, feed, http.StatusForbidden)
	check(ambiguous, edge, http.MethodGet, state, http.StatusForbidden)
}
