package policy

import (
	"encoding/json"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
)

// TypeChainRoot is the `type` of a passkey chain-root document, hsulab.chain-root/1.
const TypeChainRoot = "hsulab.chain-root/1"

// maxCredentialIDBytes bounds a WebAuthn credential ID (the spec allows up to 1023 bytes).
const maxCredentialIDBytes = 1023

// ChainRootDoc is a passkey chain root. It names the passkey that roots a device chain at chainSeq 0.
//
// There are two forms:
//   - The signed document (IssuedAt set, one WebAuthn signature by the passkey itself). A dashboard
//     creates it on the 簽名裝置 page, and it stands alone as the chain root.
//   - The implicit root (IssuedAt nil, no signature). A first CLI link signed by the same passkey
//     carries it. It has no document of its own, so the chain head before link 1 is empty, and the
//     root is trusted only together with that link (see DeviceChain.AcceptLink).
type ChainRootDoc struct {
	Type string `json:"type"`
	// UserID is the owner of the chain. A root names its owner, so a captured root cannot root another
	// account's chain (PROTOCOL.md 12.1, PK-1 follow-ups). Connect requires it to equal the JWT subject.
	UserID       string     `json:"userId"`
	CredentialID string     `json:"credentialId"`
	PublicKey    string     `json:"publicKey"`
	IssuedAt     *Timestamp `json:"issuedAt,omitempty"`
}

// PasskeyRootDescriptor returns the implicit root for a passkey of userID: an envelope with an empty
// signature list. It is the form Connect stores at chainSeq 0 for a passkey-rooted chain.
func PasskeyRootDescriptor(userID string, credentialID, publicKey []byte) (Envelope, error) {
	if !uuidPattern.MatchString(userID) {
		return Envelope{}, fail(CodeDocumentInvalid, "chain root userId is not a UUID")
	}
	if _, err := NewWebAuthnKey(publicKey); err != nil {
		return Envelope{}, err
	}
	if len(credentialID) == 0 || len(credentialID) > maxCredentialIDBytes {
		return Envelope{}, fail(CodeDocumentInvalid, "credentialId must be 1 to %d bytes", maxCredentialIDBytes)
	}
	payload, err := jcs.Marshal(ChainRootDoc{
		Type:         TypeChainRoot,
		UserID:       userID,
		CredentialID: EncodeBase64URL(credentialID),
		PublicKey:    EncodeBase64URL(publicKey),
	})
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Payload: EncodeBase64URL(payload), Signatures: []Signature{}}, nil
}

// PasskeyRootKey returns the passkey that a chain-root document names, after checking its shape.
func PasskeyRootKey(doc ChainRootDoc) (PinnedKey, []byte, error) {
	cred, err := DecodeBase64URL(doc.CredentialID)
	if err != nil || len(cred) == 0 || len(cred) > maxCredentialIDBytes {
		return PinnedKey{}, nil, fail(CodeDocumentInvalid, "chain root credentialId is not a credential ID")
	}
	pub, err := DecodeBase64URL(doc.PublicKey)
	if err != nil {
		return PinnedKey{}, nil, err
	}
	key, err := NewWebAuthnKey(pub)
	if err != nil {
		return PinnedKey{}, nil, err
	}
	return key, cred, nil
}

// isChainRootPayload reports whether raw is a hsulab.chain-root/1 document (by its type field only).
func isChainRootPayload(raw []byte) bool {
	// Only the type is read here: the full document is checked by the caller, with unknown fields refused.
	var head struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &head) == nil && head.Type == TypeChainRoot
}

// AcceptRoot verifies a signed passkey chain-root document as the first entry of an empty chain.
// The passkey must sign its own document (WebAuthn with UP and UV). The implicit form, which has no
// signature, is refused here: it is accepted only as the first entry of AcceptLink, where the link
// that follows it must be signed by the same passkey.
func (c DeviceChain) AcceptRoot(env Envelope, v Verifier) (ChainRootDoc, DeviceChain, error) {
	if c.Length != 0 {
		return ChainRootDoc{}, DeviceChain{}, fail(CodeDeviceChainSeqMismatch, "a passkey root must be the first entry")
	}
	if len(env.Signatures) == 0 {
		return ChainRootDoc{}, DeviceChain{}, fail(CodeNoSignature, "a chain root document must be signed by its passkey")
	}
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return ChainRootDoc{}, DeviceChain{}, err
	}
	var doc ChainRootDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return ChainRootDoc{}, DeviceChain{}, fail(CodeDocumentInvalid, "chain root: %v", err)
	}
	if doc.Type != TypeChainRoot {
		return ChainRootDoc{}, DeviceChain{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if doc.IssuedAt == nil {
		return ChainRootDoc{}, DeviceChain{}, fail(CodeDocumentInvalid, "a signed chain root needs issuedAt")
	}
	if err := checkRootUser(c.UserID, doc.UserID); err != nil {
		return ChainRootDoc{}, DeviceChain{}, err
	}
	key, _, err := PasskeyRootKey(doc)
	if err != nil {
		return ChainRootDoc{}, DeviceChain{}, err
	}
	if _, err := v.VerifyEnvelope(env, []PinnedKey{key}); err != nil {
		return ChainRootDoc{}, DeviceChain{}, err
	}
	next := DeviceChain{
		UserID:   doc.UserID,
		Length:   1,
		HeadHash: HashBase64URL(raw),
		Keys:     []PinnedKey{key},
	}
	return doc, next, nil
}

// acceptImplicitRoot takes the unsigned passkey root as the first entry. The result is pending: the
// root is not trusted and is not a signer until the next link, signed by the same passkey, is verified.
func (c DeviceChain) acceptImplicitRoot(raw []byte) (DeviceChain, error) {
	if c.Length != 0 {
		return DeviceChain{}, fail(CodeDeviceChainSeqMismatch, "a passkey root must be the first entry")
	}
	var doc ChainRootDoc
	if err := decodeStrict(raw, &doc); err != nil {
		return DeviceChain{}, fail(CodeDocumentInvalid, "chain root: %v", err)
	}
	if doc.Type != TypeChainRoot || doc.IssuedAt != nil {
		return DeviceChain{}, fail(CodeDocumentInvalid, "an unsigned chain root must have no issuedAt")
	}
	if err := checkRootUser(c.UserID, doc.UserID); err != nil {
		return DeviceChain{}, err
	}
	key, _, err := PasskeyRootKey(doc)
	if err != nil {
		return DeviceChain{}, err
	}
	return DeviceChain{UserID: doc.UserID, Length: 1, HeadHash: "", pendingRoot: &key}, nil
}

// checkRootUser requires a root document to name the chain's owner. An empty chain user accepts the
// root's own user (replays that start from the document).
func checkRootUser(chainUser, rootUser string) error {
	if !uuidPattern.MatchString(rootUser) {
		return fail(CodeDocumentInvalid, "chain root userId is not a UUID")
	}
	if chainUser != "" && chainUser != rootUser {
		return fail(CodeDocumentInvalid, "chain root userId does not match the chain")
	}
	return nil
}

// HasPendingRoot reports whether the chain starts with an implicit passkey root that no verified link
// has followed yet. Such a chain trusts no key.
func (c DeviceChain) HasPendingRoot() bool { return c.pendingRoot != nil }
