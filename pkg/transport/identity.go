package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

// keyIDPrefix prefixes every key ID. The key ID of a public key is
// "sha256:" + hex(SHA-256(raw 32-byte Ed25519 public key)), as in docs/PROTOCOL.md section 2.
const keyIDPrefix = "sha256:"

// Errors returned by the identity helpers and the mTLS checks.
var (
	ErrBadKey            = errors.New("transport: client key must be an Ed25519 private key")
	ErrNoPeerCertificate = errors.New("transport: peer presented no certificate")
	ErrPeerKeyType       = errors.New("transport: peer key is not Ed25519")
	ErrPeerRejected      = errors.New("transport: peer key rejected by verifier")
)

// PeerVerifier receives the key ID of a client that completed the TLS handshake. Returning an
// error rejects the session and counts as a failed mTLS handshake for the source address. The
// relay implements it as "is this key active in the feed", so no CA is involved.
type PeerVerifier func(keyID string) error

// KeyID returns the key ID of an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return keyIDPrefix + hex.EncodeToString(sum[:])
}

// ClientCertificate builds the self-signed client certificate for an Ed25519 key (the machine key
// for hsulabd, the user device key for the CLI). There is no CA; the relay pins the key ID.
func ClientCertificate(key ed25519.PrivateKey, now time.Time) (tls.Certificate, error) {
	if len(key) != ed25519.PrivateKeySize {
		return tls.Certificate{}, ErrBadKey
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return tls.Certificate{}, ErrBadKey
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: KeyID(pub)},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// peerKeyID extracts the key ID from the client certificate of a completed handshake.
func peerKeyID(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", ErrNoPeerCertificate
	}
	pub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrPeerKeyType
	}
	return KeyID(pub), nil
}
