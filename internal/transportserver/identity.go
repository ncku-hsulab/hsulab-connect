package transportserver

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// Errors returned by the mTLS identity check.
var (
	ErrNoPeerCertificate = errors.New("transportserver: peer presented no certificate")
	ErrPeerKeyType       = errors.New("transportserver: peer key is not Ed25519")
	ErrPeerRejected      = errors.New("transportserver: peer key rejected by verifier")
)

// PeerVerifier receives the key ID of a client that completed the TLS handshake. Returning an
// error rejects the session and counts as a failed mTLS handshake for the source address. The
// relay implements it as "is this key active in the feed", so no CA is involved.
type PeerVerifier func(keyID string) error

// peerKeyID extracts the key ID from the client certificate of a completed handshake.
func peerKeyID(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", ErrNoPeerCertificate
	}
	pub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrPeerKeyType
	}
	return transport.KeyID(pub), nil
}
