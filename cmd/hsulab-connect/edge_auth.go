package main

import (
	"crypto/x509"
	"net/http"
)

// An edge certificate must never open the relay feed, even when its chain
// also validates under the relay CA. Dispatch to disjoint muxes before routing.
func separateEdgeClients(relayCA, edgeCA *x509.CertPool, relay, edge http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if relayCA == nil || edgeCA == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		peers := r.TLS.PeerCertificates
		intermediates := x509.NewCertPool()
		for _, p := range peers[1:] {
			intermediates.AddCert(p)
		}
		verify := func(roots *x509.CertPool) bool {
			_, err := peers[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
			return err == nil
		}
		a, b := verify(relayCA), verify(edgeCA)
		switch {
		case a && !b:
			relay.ServeHTTP(w, r)
		case b && !a:
			edge.ServeHTTP(w, r)
		default:
			http.Error(w, "ambiguous client", http.StatusForbidden)
		}
	})
}
