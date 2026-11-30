package transportserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// CertFunc is the signature of tls.Config.GetCertificate. The listeners take one so that the
// server certificate can change between handshakes.
type CertFunc func(*tls.ClientHelloInfo) (*tls.Certificate, error)

// DefaultCertPollInterval is the interval CertReloader.Watch uses when given a non-positive one.
const DefaultCertPollInterval = 30 * time.Second

// ErrNoCertificate reports that a CertReloader has no certificate. NewCertReloader never returns
// such a reloader, so this is only seen on a zero value.
var ErrNoCertificate = errors.New("transport: no server certificate loaded")

// StaticCertificate returns a CertFunc that always returns cert.
func StaticCertificate(cert tls.Certificate) CertFunc {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &cert, nil
	}
}

// CertReloader serves a server certificate read from a PEM certificate file and a PEM key file,
// as cert-manager writes them (tls.crt and tls.key). Reload re-reads the files when their
// modification time or size changes, and swaps in the new pair only when its contents differ and
// it parses. A failed reload keeps the last good certificate.
//
// The zero value is not usable; create one with NewCertReloader.
type CertReloader struct {
	certFile string
	keyFile  string

	mu     sync.RWMutex
	cert   *tls.Certificate
	sig    fileSignature
	digest [sha256.Size]byte
}

// fileSignature is the cheap check that decides whether the files need to be read again.
type fileSignature struct {
	certMod, keyMod   int64
	certSize, keySize int64
}

// NewCertReloader loads the certificate pair once and returns a reloader for it. It fails if the
// files cannot be read or do not form a valid pair.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{certFile: certFile, keyFile: keyFile}
	if _, err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate returns the current certificate. It has the signature of tls.Config.GetCertificate
// and never blocks on file I/O.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, ErrNoCertificate
	}
	return r.cert, nil
}

// Reload checks the files and swaps in the certificate if its contents changed. It reports whether
// the served certificate changed. On error the previous certificate stays in use. Errors name the
// files but never include key material.
func (r *CertReloader) Reload() (bool, error) {
	sig, err := r.stat()
	if err != nil {
		return false, err
	}
	r.mu.RLock()
	unchanged := r.cert != nil && sig == r.sig
	r.mu.RUnlock()
	if unchanged {
		return false, nil
	}

	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return false, fmt.Errorf("transport: read certificate file: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return false, fmt.Errorf("transport: read key file: %w", err)
	}
	digest := pairDigest(certPEM, keyPEM)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && digest == r.digest {
		// Touched but not changed (for example a rewrite with the same bytes).
		r.sig = sig
		return false, nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// The pair may be mid-write; the signature is not stored, so the next check reads again.
		return false, fmt.Errorf("transport: certificate pair rejected: %w", err)
	}
	r.cert = &pair
	r.sig = sig
	r.digest = digest
	return true, nil
}

// Watch calls Reload every interval until ctx ends. Errors go to onError when it is non-nil, so the
// caller can log them. A non-positive interval means DefaultCertPollInterval. Start it in a goroutine.
func (r *CertReloader) Watch(ctx context.Context, interval time.Duration, onError func(error)) {
	if interval <= 0 {
		interval = DefaultCertPollInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := r.Reload(); err != nil && onError != nil {
				onError(err)
			}
		}
	}
}

func (r *CertReloader) stat() (fileSignature, error) {
	ci, err := os.Stat(r.certFile)
	if err != nil {
		return fileSignature{}, fmt.Errorf("transport: stat certificate file: %w", err)
	}
	ki, err := os.Stat(r.keyFile)
	if err != nil {
		return fileSignature{}, fmt.Errorf("transport: stat key file: %w", err)
	}
	return fileSignature{
		certMod:  ci.ModTime().UnixNano(),
		keyMod:   ki.ModTime().UnixNano(),
		certSize: ci.Size(),
		keySize:  ki.Size(),
	}, nil
}

// pairDigest identifies a certificate and key by their bytes. The separator keeps the two
// fields from running together.
func pairDigest(certPEM, keyPEM []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write(keyPEM)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}
