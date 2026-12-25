// Package meshsigner requests short-lived Portal evidence for the signer of
// a previously verified mesh policy. No private policy is returned to peers.
package meshsigner

import (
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

// SignerOf finds who signed env in the signer's current chain. The caller has verified the signature. Every request to
// Portal takes its links from here, so they always reach the revocations that Portal checks (PROTOCOL.md 12.34, rule 6).
func SignerOf(chain []db.UserDeviceKey, env policy.Envelope) (Signer, error) {
	if len(chain) == 0 || chain[0].ChainSeq != 0 || chain[0].Kind != "PASSKEY" || len(env.Signatures) != 1 {
		return Signer{}, errUnavailable
	}
	key, ok := devicechain.LiveSigner(chain, env.Signatures[0].KeyID)
	if !ok {
		return Signer{}, devicechain.ErrNoSigner
	}
	keyID := policy.KeyIDFor(key.PublicKey)
	links, err := devicechain.SignerLinks(chain, keyID)
	if err != nil {
		return Signer{}, err
	}
	who := subject{UserID: key.UserID.String(), RootKeyID: policy.KeyIDFor(chain[0].PublicKey), KeyID: keyID}
	return Signer{subject: who, Links: links, PublicKey: key.PublicKey}, nil
}
