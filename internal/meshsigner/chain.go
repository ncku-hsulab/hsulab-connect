// Package meshsigner requests short-lived Portal evidence for the signer of
// a previously verified mesh policy. No private policy is returned to peers.
package meshsigner

import (
	"encoding/json"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type subject struct {
	UserID    string `json:"userId"`
	RootKeyID string `json:"rootKeyId"`
	KeyID     string `json:"keyId"`
}

type request struct {
	subject
	Links []policy.Envelope `json:"links"`
}

// selectSigner projects an already verified envelope. It does not establish
// trust. Only the pinned user's prefix through the signer is needed. A root
// signature needs no chain, even if the upload included other proofs.
func selectSigner(pin policy.SignerChain, env policy.Envelope) (request, bool) {
	if pin.Validate() != nil || len(env.Chains) > policy.MaxChainProofs {
		return request{}, false
	}
	signed := make(map[string]bool)
	for _, s := range env.Signatures {
		if s.Type != policy.KeyTypeEd25519 && s.Type != policy.KeyTypeWebAuthn {
			return request{}, false
		}
		signed[s.KeyID] = true
	}
	who := subject{UserID: pin.UserID, RootKeyID: pin.RootKeyID, KeyID: pin.RootKeyID}
	if signed[pin.RootKeyID] {
		return request{who, []policy.Envelope{}}, true
	}
	var shortest []policy.Envelope
	for _, proof := range env.Chains {
		links := proof.Links
		if proof.Delegation != nil || len(links) < 2 || len(links) > policy.MaxChainLinks || !matchesRoot(pin, links[0]) {
			continue
		}
		for i := 1; i < len(links) && (shortest == nil || i+1 < len(shortest)); i++ {
			raw, err := policy.DecodeBase64URL(links[i].Payload)
			if err != nil {
				break
			}
			if policy.IsApprovalPayload(raw) {
				continue // An enrollment occupies a chain position but cannot sign.
			}
			var link policy.DeviceLink
			if json.Unmarshal(raw, &link) != nil || link.Type != policy.TypeDeviceLink || link.UserID != pin.UserID || link.ChainSeq != uint64(i) {
				break
			}
			if link.Kind == policy.KindDevice && signed[link.NewKey.KeyID] {
				who.KeyID, shortest = link.NewKey.KeyID, links[:i+1]
				break
			}
		}
	}
	if shortest == nil {
		return request{}, false
	}
	return request{who, flatLinks(shortest)}, true
}

// flatLinks never forwards nested proofs, unrelated chains, or a delegation.
func flatLinks(links []policy.Envelope) []policy.Envelope {
	out := make([]policy.Envelope, len(links))
	for i, link := range links {
		out[i] = policy.Envelope{Payload: link.Payload, Signatures: link.Signatures}
	}
	return out
}

func matchesRoot(pin policy.SignerChain, link policy.Envelope) bool {
	raw, err := policy.DecodeBase64URL(link.Payload)
	var first policy.DeviceLink
	if err != nil || json.Unmarshal(raw, &first) != nil || first.UserID != pin.UserID {
		return false
	}
	switch first.Type {
	case policy.TypeDeviceLink:
		return first.ChainSeq == 0 && first.Kind == policy.KindDevice && first.NewKey.KeyID == pin.RootKeyID
	case policy.TypeChainRoot:
		var root policy.ChainRootDoc
		if json.Unmarshal(raw, &root) != nil {
			return false
		}
		key, _, err := policy.PasskeyRootKey(root)
		return err == nil && key.ID == pin.RootKeyID
	}
	return false
}
