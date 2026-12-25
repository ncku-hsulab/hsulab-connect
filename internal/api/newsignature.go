package api

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Whether a key may sign something new (PROTOCOL.md 12.35, rule 5). Every route that stores a signed document asks here,
// in the transaction that stores it and after lockOwnChain, once the signature is verified. devicechain.LiveSigner
// answers the other question, whether what a key signed before still stands: a Passkey that was removed in Portal and
// not revoked keeps its old signatures and makes no new one.

// requireNewSignature refuses a document unless member may make its signature now: with a live key of their own chain, or
// with a browser key that such a Passkey delegated. It returns the chain key. notLive answers for every other key.
func requireNewSignature(ctx context.Context, q *db.Queries, member uuid.UUID, env policy.Envelope, notLive error) (db.UserDeviceKey, error) {
	if len(env.Signatures) != 1 {
		return db.UserDeviceKey{}, unprocessable("signature_count", "the document needs exactly one signature")
	}
	sig := env.Signatures[0]
	if sig.Type != policy.KeyTypeP256 {
		return requireNewSigner(ctx, q, member, sig.KeyID, notLive)
	}
	// The verifier skips the proofs of chains it does not trust, so each delegation in the envelope must pass.
	var passkey db.UserDeviceKey
	err := notLive
	for _, proof := range env.Chains {
		if proof.Delegation == nil {
			continue
		}
		if len(proof.Delegation.Signatures) != 1 {
			return db.UserDeviceKey{}, notLive
		}
		if passkey, err = requireNewSigner(ctx, q, member, proof.Delegation.Signatures[0].KeyID, notLive); err != nil {
			return db.UserDeviceKey{}, err
		}
	}
	return passkey, err
}

// requireNewSigner returns the live key of member's chain that has keyID. A Passkey must also be registered in Portal.
func requireNewSigner(ctx context.Context, q *db.Queries, member uuid.UUID, keyID string, notLive error) (db.UserDeviceKey, error) {
	rows, err := q.ListDeviceKeysForUser(ctx, member)
	if err != nil {
		return db.UserDeviceKey{}, internalErr(err)
	}
	key, live := devicechain.LiveSigner(rows, keyID)
	if !live {
		return db.UserDeviceKey{}, notLive
	}
	if key.Kind == "PASSKEY" {
		if err := requirePasskeyRegistered(ctx, q, member, key.PublicKey); err != nil {
			return db.UserDeviceKey{}, err
		}
	}
	return key, nil
}

// requirePasskeyRegistered refuses a Passkey that passkeyRegistered does not list.
func requirePasskeyRegistered(ctx context.Context, q *db.Queries, member uuid.UUID, cose []byte) error {
	registered, err := passkeyRegistered(ctx, q, member, cose)
	if err == nil && !registered {
		return unprocessable("passkey_not_registered", "this passkey is not registered to the account for signing")
	}
	return err
}

// passkeyRegistered reports whether Portal lists a Passkey as a signing Passkey of member now. A key ID is sha256: plus
// the hex SHA-256 of the COSE_Key bytes, as stored. A missing list is empty, so nothing is accepted until Portal sends
// it. The retired chain root is listed because it is bound to the member, not because it is registered.
func passkeyRegistered(ctx context.Context, q *db.Queries, member uuid.UUID, cose []byte) (bool, error) {
	user, err := q.GetDirectoryUser(ctx, member)
	if noRows(err) {
		return false, nil
	}
	if err != nil {
		return false, internalErr(err)
	}
	keyID := policy.KeyIDFor(cose)
	return slices.Contains(user.PasskeyKeyIds, keyID) && user.RetiredRootKeyID.String != keyID, nil
}

// requireBoundRoot refuses to extend a chain whose Passkey root Portal does not bind to member: no machine trusts such a
// chain, so the member has to start a new one. A retired root is bound.
func requireBoundRoot(ctx context.Context, q *db.Queries, member uuid.UUID, rows []db.UserDeviceKey) error {
	root, ok := devicechain.Root(rows)
	if !ok || root.Kind != "PASSKEY" {
		return nil
	}
	user, err := q.GetDirectoryUser(ctx, member)
	if err != nil {
		return internalErr(err)
	}
	if slices.Contains(user.PasskeyKeyIds, policy.KeyIDFor(root.PublicKey)) {
		return nil
	}
	return conflict("chain_root_unbound", "the Passkey that started this chain is no longer known to Portal; reset the chain to sign again")
}
