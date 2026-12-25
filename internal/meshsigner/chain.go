// Package meshsigner requests short-lived Portal evidence for the signer of
// a previously verified mesh policy. No private policy is returned to peers.
package meshsigner

import (
	"errors"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

type subject struct {
	UserID    string `json:"userId"`
	RootKeyID string `json:"rootKeyId"`
	KeyID     string `json:"keyId"`
}

// Signer is the live key that signed a document, and the links that prove it to Portal.
type Signer struct {
	subject
	Links []policy.Envelope `json:"links"`
	// PublicKey is not sent: Portal reads it from the links.
	PublicKey []byte `json:"-"`
}

// ErrNotSigner means that no live key of a Passkey-rooted chain signed the document.
var ErrNotSigner = errors.New("the document is not signed by a live key of a Passkey-rooted chain")

// SignerOf finds who signed env in the signer's current chain. The caller has verified the signature. Every request to
// Portal takes its links from here, so they always reach the revocations that Portal checks (PROTOCOL.md 12.34, rule 6).
func SignerOf(chain []db.UserDeviceKey, env policy.Envelope) (Signer, error) {
	root, ok := devicechain.Root(chain)
	if !ok || root.Kind != "PASSKEY" {
		return Signer{}, ErrNotSigner
	}
	key, live := devicechain.LiveSignerOf(chain, env)
	if !live {
		return Signer{}, ErrNotSigner
	}
	links, err := devicechain.SignerLinks(chain, key)
	if err != nil {
		return Signer{}, err
	}
	who := subject{UserID: key.UserID.String(), RootKeyID: policy.KeyIDFor(root.PublicKey), KeyID: policy.KeyIDFor(key.PublicKey)}
	return Signer{subject: who, Links: links, PublicKey: key.PublicKey}, nil
}
