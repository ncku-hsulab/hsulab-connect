package policy

import (
	"maps"
	"slices"
)

// Limits on chain proofs carried by one envelope. They bound the work a verifier does before
// it checks any signature.
const (
	MaxChainProofs = 8
	MaxChainLinks  = 32
)

// SignerChain pins one user's device-link chain as a signer of machine-policy/1 (PROTOCOL.md
// section 4.1, decision Q3). Any active key that is a member of that chain may sign, and the
// chain must be proven inside the envelope by a ChainProof whose root is RootKeyID.
type SignerChain struct {
	UserID    string `json:"userId"`
	RootKeyID string `json:"chainRootKeyId"`
}

// ChainProof is a device-link chain from its self-signed root (links[0]) to the signing key. It is
// verified offline by replaying DeviceChain.AcceptLink from the empty chain.
type ChainProof struct {
	Links []Envelope `json:"links"`
}

// Validate checks the structure of a pinned chain.
func (c SignerChain) Validate() error {
	if !uuidPattern.MatchString(c.UserID) {
		return fail(CodeDocumentInvalid, "signer userId is not a UUID")
	}
	if !keyIDPattern.MatchString(c.RootKeyID) {
		return fail(CodeDocumentInvalid, "signer chainRootKeyId is not a key ID")
	}
	return nil
}

// VerifySigners verifies env against the pinned chains. The trusted keys are the members of
// every proven chain whose root is pinned for the same user. revoked maps a revoked device key ID to
// its revokedAtChainSeq (the chain length at revocation). A new signature by any revoked key is
// rejected. Passkey links were verified with UV by AcceptLink.
func (v Verifier) VerifySigners(env Envelope, pins []SignerChain, revoked map[string]uint64) ([]byte, error) {
	return v.verifySigners(env, pins, revoked, nil)
}

// verifySigners is VerifySigners with extra trusted keys. The machine policy chain passes its own machine
// key here when it is pinned, so that a local reset can re-pin the signers (I4 follow-ups).
func (v Verifier) verifySigners(env Envelope, pins []SignerChain, revoked map[string]uint64, extra []PinnedKey) ([]byte, error) {
	if len(env.Signatures) == 0 {
		return nil, fail(CodeNoSignature, "envelope has no signatures")
	}
	for _, sig := range env.Signatures {
		if _, bad := revoked[sig.KeyID]; bad {
			return nil, fail(CodeSignerRevoked, "signing key %s is revoked", sig.KeyID)
		}
	}
	trusted, err := v.trustedChainKeys(env, pins, revoked)
	if err != nil {
		return nil, err
	}
	return v.VerifyEnvelope(env, append(trusted, extra...))
}

func (v Verifier) trustedChainKeys(env Envelope, pins []SignerChain, revoked map[string]uint64) ([]PinnedKey, error) {
	if len(env.Chains) > MaxChainProofs {
		return nil, fail(CodeDocumentInvalid, "more than %d chain proofs", MaxChainProofs)
	}
	var trusted []PinnedKey
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 || len(proof.Links) > MaxChainLinks {
			return nil, fail(CodeDocumentInvalid, "chain proof must have 1 to %d links", MaxChainLinks)
		}
		keys, userID, err := v.replayChain(proof.Links, revoked)
		if err != nil {
			return nil, err
		}
		if !rootPinned(pins, userID, keys[0].ID) {
			// A proven chain that is not pinned is simply not trusted for this step.
			continue
		}
		trusted = append(trusted, keys...)
	}
	return trusted, nil
}

// replayChain verifies links in order from the empty chain and returns the member keys (root first)
// and the user ID. A link signed by a revoked key is valid only if its chainSeq is below the key's
// revokedAtChainSeq: the key may have added devices before it was revoked, never after.
func (v Verifier) replayChain(links []Envelope, revoked map[string]uint64) ([]PinnedKey, string, error) {
	chain, err := v.replayState("", links, revoked)
	if err != nil {
		return nil, "", err
	}
	return slices.Clone(chain.Keys), chain.UserID, nil
}

// VerifyChain replays a chain proof (links from the root to the last link) from the empty chain. userID
// is the owner the chain must belong to; it may be empty when the first link names it. It returns the
// verified state, or an error when any link fails or the proof ends in an unlinked passkey root. A
// passkey root without a following link trusts no key.
func VerifyChain(userID string, links []Envelope, v Verifier) (DeviceChain, error) {
	return v.replayState(userID, links, nil)
}

func (v Verifier) replayState(userID string, links []Envelope, revoked map[string]uint64) (DeviceChain, error) {
	if len(links) == 0 {
		return DeviceChain{}, fail(CodeDocumentInvalid, "chain proof has no links")
	}
	if userID == "" {
		var err error
		if userID, err = chainUserID(links); err != nil {
			return DeviceChain{}, err
		}
	}
	chain := NewDeviceChain(userID)
	for _, link := range links {
		for _, sig := range link.Signatures {
			if at, bad := revoked[sig.KeyID]; bad && chain.Length >= at {
				return DeviceChain{}, fail(CodeSignerRevoked, "chain link %d signed by key %s revoked at chain length %d", chain.Length, sig.KeyID, at)
			}
		}
		_, next, err := chain.AcceptLink(link, v)
		if err != nil {
			return DeviceChain{}, err
		}
		chain = next
	}
	if chain.HasPendingRoot() {
		return DeviceChain{}, fail(CodePasskeyRootUnlinked, "passkey root is not followed by a link it signed")
	}
	return chain, nil
}

// chainUserID returns the user that a chain proof names: the userId of its first entry that carries one.
// A passkey root names its user in the document (PROTOCOL.md 12.1, PK-1 follow-ups).
func chainUserID(links []Envelope) (string, error) {
	raw, err := decodePayloadBytes(links[0])
	if err != nil {
		return "", err
	}
	if !isChainRootPayload(raw) {
		return linkUserID(links[0])
	}
	var doc ChainRootDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return "", fail(CodeDocumentInvalid, "chain root: %v", err)
	}
	return doc.UserID, nil
}

func linkUserID(env Envelope) (string, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return "", err
	}
	var link DeviceLink
	if err := decodeStrict(raw, &link); err != nil {
		return "", fail(CodeDocumentInvalid, "device link: %v", err)
	}
	return link.UserID, nil
}

func rootPinned(pins []SignerChain, userID, rootKeyID string) bool {
	for _, p := range pins {
		if p.UserID == userID && p.RootKeyID == rootKeyID {
			return true
		}
	}
	return false
}

// validateSignerChains checks a signer set: non-empty, valid entries, no duplicate user.
func validateSignerChains(signers []SignerChain) error {
	if len(signers) == 0 {
		return fail(CodeDocumentInvalid, "signer set is empty")
	}
	seen := map[string]bool{}
	for _, s := range signers {
		if err := s.Validate(); err != nil {
			return err
		}
		if seen[s.UserID] {
			return fail(CodeDocumentInvalid, "duplicate signer user %s", s.UserID)
		}
		seen[s.UserID] = true
	}
	return nil
}

// cloneRevoked copies a revoked-key map (nil becomes empty).
func cloneRevoked(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return map[string]uint64{}
	}
	return maps.Clone(m)
}
