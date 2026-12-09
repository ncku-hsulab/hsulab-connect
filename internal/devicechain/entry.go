package devicechain

import (
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// ProofLengths returns, for each entry of a live chain (rows in chain_seq order), the length of the shortest prefix
// that proves that entry's key as a signer: the chain up to and including the entry, extended to the revocation
// position of every revoked key that signed a link inside it. A verifier refuses a proof whose links by a revoked key
// stop short of that key's revocation position (policy.Verifier.replayState), so the prefix must reach it; nothing
// past it is needed. A signature therefore carries the links it needs, not every MACHINE entry enrolled since.
func ProofLengths(rows []db.UserDeviceKey) ([]int, error) {
	revokedAt := map[string]int{}
	for _, r := range rows {
		if r.RevokedAt.Valid && r.RevokedAtChainSeq.Valid {
			revokedAt[policy.KeyIDFor(r.PublicKey)] = int(r.RevokedAtChainSeq.Int32)
		}
	}
	// reach[j] is the furthest revocation position among the signers of link j (0 when none is revoked).
	reach := make([]int, len(rows))
	for j, r := range rows {
		env, err := policy.DecodeEnvelope(r.LinkEnvelope)
		if err != nil {
			return nil, err
		}
		for _, sig := range env.Signatures {
			reach[j] = max(reach[j], revokedAt[sig.KeyID])
		}
	}
	out := make([]int, len(rows))
	for i := range rows {
		end := i + 1
		for j := 0; j < end && j < len(rows); j++ {
			end = max(end, reach[j])
		}
		out[i] = min(end, len(rows))
	}
	return out, nil
}

// SignerProofLength is the prefix that proves every key of the chain that may sign (an active PASSKEY or CLI key):
// what a document needs when the server does not know which of the person's keys will sign it. Zero when none may.
func SignerProofLength(rows []db.UserDeviceKey) (int, error) {
	lengths, err := ProofLengths(rows)
	if err != nil {
		return 0, err
	}
	n := 0
	for i, r := range rows {
		if !r.RevokedAt.Valid && r.Kind != "MACHINE" {
			n = max(n, lengths[i])
		}
	}
	return n, nil
}
