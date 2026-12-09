// Package chainentry is the stored form of device-chain entries and of the chain proofs that envelopes carry
// (PROTOCOL.md 12.1a, "Chain entries"). The API stores through it, and migration 00046 rewrote the older rows with it.
package chainentry

import "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

// Entry is the stored form of a chain entry: its payload and signatures, canonical, and never a chain proof. A link
// is verified by the chain it sits in, so a proof it arrived with proves nothing more once stored. Kept, it would be
// copied into every later proof that carries this link, and a MACHINE entry's proof holds the entries before it, so
// each enrollment would double the chain (PROTOCOL.md 12.1a, "Chain entries").
func Entry(env policy.Envelope) ([]byte, error) {
	return policy.Envelope{Payload: env.Payload, Signatures: env.Signatures}.Canonical()
}

// Head is the chain head after a stored entry: the hash of its payload, or of the embedded MACHINE link for an
// enrollment approval bundle (policy.ChainEntryHash).
func Head(stored []byte) (string, error) {
	env, err := policy.DecodeEnvelope(stored)
	if err != nil {
		return "", err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return "", err
	}
	return policy.ChainEntryHash(payload)
}

// FlattenProofs returns env with every link of its chain proofs as an Entry, so a stored envelope holds each chain
// once. The signatures cover the payloads only, so the envelope verifies exactly as before.
func FlattenProofs(env policy.Envelope) policy.Envelope {
	if len(env.Chains) == 0 {
		return env
	}
	out := env
	out.Chains = make([]policy.ChainProof, len(env.Chains))
	for i, proof := range env.Chains {
		links := make([]policy.Envelope, len(proof.Links))
		for j, l := range proof.Links {
			links[j] = policy.Envelope{Payload: l.Payload, Signatures: l.Signatures}
		}
		out.Chains[i] = policy.ChainProof{Links: links, Delegation: proof.Delegation}
	}
	return out
}
