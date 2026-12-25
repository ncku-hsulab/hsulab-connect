package devicechain

import (
	"errors"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

var errProofTooLong = errors.New("the signer needs more chain links than one proof may hold")

// Root returns the root of a chain. It names the chain and may be revoked (PROTOCOL.md 12.35, rule 4), so whoever
// accepts a signature must ask LiveSigner instead.
func Root(rows []db.UserDeviceKey) (db.UserDeviceKey, bool) {
	i := slices.IndexFunc(rows, func(k db.UserDeviceKey) bool { return k.ChainSeq == 0 })
	if i < 0 {
		return db.UserDeviceKey{}, false
	}
	return rows[i], true
}

// canSign reports whether k is a live signer. A MACHINE key never signs for its owner.
func canSign(k db.UserDeviceKey) bool {
	return !k.RevokedAt.Valid && k.Kind != "MACHINE"
}

// LiveSigner returns the key of the chain that has keyID and is not revoked: what it signed stands. It does not say that
// the key may sign something new, because it does not know whether Portal still lists a Passkey (PROTOCOL.md 12.35, rule
// 5). internal/api/newsignature.go decides that.
func LiveSigner(rows []db.UserDeviceKey, keyID string) (db.UserDeviceKey, bool) {
	i := slices.IndexFunc(rows, func(k db.UserDeviceKey) bool { return canSign(k) && policy.KeyIDFor(k.PublicKey) == keyID })
	if i < 0 {
		return db.UserDeviceKey{}, false
	}
	return rows[i], true
}

// LiveSignerOf returns the live key of the chain that signed env, a document that takes exactly one signature. It reads
// who signed. The caller verifies the signature.
func LiveSignerOf(rows []db.UserDeviceKey, env policy.Envelope) (db.UserDeviceKey, bool) {
	if len(env.Signatures) != 1 {
		return db.UserDeviceKey{}, false
	}
	return LiveSigner(rows, env.Signatures[0].KeyID)
}

// Links decodes stored chain entries into the links of a chain proof.
func Links(rows []db.UserDeviceKey) ([]policy.Envelope, error) {
	links := make([]policy.Envelope, 0, len(rows))
	for _, k := range rows {
		link, err := policy.DecodeEnvelope(k.LinkEnvelope)
		if err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, nil
}

// SignerLinks returns the links that prove signer, a live key of the chain, to Portal (PROTOCOL.md 12.35, rule 6): the
// shortest sufficient prefix of the chain, and none for the root, which Portal knows.
func SignerLinks(rows []db.UserDeviceKey, signer db.UserDeviceKey) ([]policy.Envelope, error) {
	if signer.ChainSeq == 0 {
		return []policy.Envelope{}, nil
	}
	lengths, err := ProofLengths(rows)
	if err != nil {
		return nil, err
	}
	seq := int(signer.ChainSeq)
	if seq >= len(lengths) {
		return nil, errors.New("the device chain has a gap")
	}
	if lengths[seq] > policy.MaxChainLinks {
		return nil, errProofTooLong
	}
	return Links(rows[:lengths[seq]])
}
