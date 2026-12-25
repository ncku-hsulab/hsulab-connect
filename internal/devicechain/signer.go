package devicechain

import (
	"errors"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// ErrNoSigner means that a key may not sign for the chain: it is not in it, it is revoked, or it is a MACHINE key.
var ErrNoSigner = errors.New("the key is not a live signer of the device chain")

var errProofTooLong = errors.New("the signer needs more chain links than one proof may hold")

// canSign reports whether k may sign now. A MACHINE key never signs for its owner.
func canSign(k db.UserDeviceKey) bool {
	return !k.RevokedAt.Valid && k.Kind != "MACHINE"
}

// LiveSigner returns the key of the chain that has keyID and may sign now.
func LiveSigner(rows []db.UserDeviceKey, keyID string) (db.UserDeviceKey, bool) {
	i := liveSignerIndex(rows, keyID)
	if i < 0 {
		return db.UserDeviceKey{}, false
	}
	return rows[i], true
}

func liveSignerIndex(rows []db.UserDeviceKey, keyID string) int {
	return slices.IndexFunc(rows, func(k db.UserDeviceKey) bool { return canSign(k) && policy.KeyIDFor(k.PublicKey) == keyID })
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

// SignerLinks returns the links that prove a live signer to Portal (PROTOCOL.md 12.34, rule 6): the shortest sufficient
// prefix of the chain, and none for the root, which Portal knows.
func SignerLinks(rows []db.UserDeviceKey, keyID string) ([]policy.Envelope, error) {
	i := liveSignerIndex(rows, keyID)
	if i < 0 {
		return nil, ErrNoSigner
	}
	if rows[i].ChainSeq == 0 {
		return []policy.Envelope{}, nil
	}
	lengths, err := ProofLengths(rows)
	if err != nil {
		return nil, err
	}
	if lengths[i] > policy.MaxChainLinks {
		return nil, errProofTooLong
	}
	return Links(rows[:lengths[i]])
}
