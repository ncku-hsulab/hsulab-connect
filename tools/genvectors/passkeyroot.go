package main

import (
	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
)

// ---- passkey-rooted chains (PROTOCOL.md 12.1, "Passkey-rooted chain creation") ----
//
// A chain whose root is a passkey is replayed from its entries: an implicit root (an unsigned
// hsulab.chain-root/1 descriptor, followed by a link that the same passkey signs) or a signed root
// document. Verification goes through policy.VerifyChain.

type passkeyRootCase struct {
	Name     string            `json:"name"`
	Now      string            `json:"now"`
	Verifier verifierJSON      `json:"verifier"`
	UserID   string            `json:"userId"`
	Links    []policy.Envelope `json:"links"`
	Expect   passkeyRootExpect `json:"expect"`
}

type passkeyRootExpect struct {
	Accept   bool               `json:"accept,omitempty"`
	Reject   string             `json:"reject,omitempty"`
	Length   uint64             `json:"length,omitempty"`
	HeadHash string             `json:"headHash,omitempty"`
	Keys     []policy.SignerRef `json:"keys,omitempty"`
}

type passkeyRootFile struct {
	Format string            `json:"format"`
	Suite  string            `json:"suite"`
	Cases  []passkeyRootCase `json:"cases"`
}

// rootDocPayload returns the canonical signed chain-root document for a passkey.
func rootDocPayload(credentialID []byte, passkey keyPair) []byte {
	return rootDocPayloadFor(userA, credentialID, passkey)
}

// rootDocPayloadFor returns the canonical signed chain-root document of userID for a passkey.
func rootDocPayloadFor(userID string, credentialID []byte, passkey keyPair) []byte {
	ts := policy.NewTimestamp(issuedAt)
	out, err := jcs.Marshal(policy.ChainRootDoc{
		Type:         policy.TypeChainRoot,
		UserID:       userID,
		CredentialID: policy.EncodeBase64URL(credentialID),
		PublicKey:    policy.EncodeBase64URL(passkey.pin.Public),
		IssuedAt:     &ts,
	})
	must(err)
	return out
}

func passkeyRootVectors() passkeyRootFile {
	passkey := es256Passkey("passkey root A")
	other := es256Passkey("passkey root B")
	credA := label("passkey root A credential")
	credB := label("passkey root B credential")
	cli := ed25519Key("passkey root CLI laptop")

	desc, err := policy.PasskeyRootDescriptor(userA, credA, passkey.pin.Public)
	must(err)
	descPayload, err := policy.DecodeBase64URL(desc.Payload)
	must(err)
	descHash := policy.HashBase64URL(descPayload)

	link1 := devicePayload(userA, 1, "", cli.ref("laptop"), noiseKeyB64("laptop"), "laptop")
	link1Hash := policy.HashBase64URL(link1)
	signedLink1 := policy.NewEnvelope(link1, passkey.assert(link1, assertionOpts{}))

	rootDoc := rootDocPayload(credA, passkey)
	rootDocHash := policy.HashBase64URL(rootDoc)
	signedRootDoc := policy.NewEnvelope(rootDoc, passkey.assert(rootDoc, assertionOpts{}))
	linkAfterDoc := devicePayload(userA, 1, rootDocHash, cli.ref("laptop"), noiseKeyB64("laptop"), "laptop")
	signedLinkAfterDoc := policy.NewEnvelope(linkAfterDoc, passkey.assert(linkAfterDoc, assertionOpts{}))

	// A descriptor for the wrong passkey (the link is signed by passkey A).
	descB, err := policy.PasskeyRootDescriptor(userA, credB, other.pin.Public)
	must(err)

	// The implicit root must not carry issuedAt.
	withIssued := mustJSONCanonical(rootDocPayload(credA, passkey))
	unsignedWithIssued := policy.Envelope{Payload: policy.EncodeBase64URL(withIssued), Signatures: []policy.Signature{}}

	keyA := []policy.SignerRef{passkey.ref("passkey root A"), cli.ref("laptop")}

	docB := rootDocPayloadFor(userB, credA, passkey)

	return passkeyRootFile{Format: formatName, Suite: "passkey-root", Cases: []passkeyRootCase{
		{
			Name: "accepted: implicit passkey root, first CLI link signed by the same passkey with UV",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{desc, signedLink1},
			Expect: passkeyRootExpect{Accept: true, Length: 2, HeadHash: link1Hash, Keys: keyA},
		},
		{
			Name: "accepted: signed passkey root document, then a CLI link that chains to it",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{signedRootDoc, signedLinkAfterDoc},
			Expect: passkeyRootExpect{Accept: true, Length: 2, HeadHash: policy.HashBase64URL(linkAfterDoc), Keys: []policy.SignerRef{passkey.ref("passkey root A"), cli.ref("laptop")}},
		},
		{
			Name: "accepted: signed passkey root document alone",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{signedRootDoc},
			Expect: passkeyRootExpect{Accept: true, Length: 1, HeadHash: rootDocHash, Keys: []policy.SignerRef{passkey.ref("passkey root A")}},
		},
		{
			Name: "rejected: passkey root with no link",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{desc},
			Expect: passkeyRootExpect{Reject: "passkey_root_unlinked"},
		},
		{
			Name: "rejected: wrong credential, the link is signed by a passkey other than the root",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{descB, signedLink1},
			Expect: passkeyRootExpect{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "rejected: user verification missing on the root's link",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{desc, policy.NewEnvelope(link1, passkey.assert(link1, assertionOpts{flags: 0x01}))},
			Expect: passkeyRootExpect{Reject: "webauthn_user_verification_missing"},
		},
		{
			Name: "rejected: wrong origin on the root's link",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{desc, policy.NewEnvelope(link1, passkey.assert(link1, assertionOpts{origin: "https://evil.example"}))},
			Expect: passkeyRootExpect{Reject: "webauthn_origin_mismatch"},
		},
		{
			Name: "rejected: challenge is not base64url(SHA-256(link payload))",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{desc, policy.NewEnvelope(link1, passkey.assert(link1, assertionOpts{challenge: policy.HashBase64URL(label("another payload"))}))},
			Expect: passkeyRootExpect{Reject: "webauthn_challenge_mismatch"},
		},
		{
			Name: "rejected: implicit root is followed by a link whose prevHash is a non-empty head",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links: []policy.Envelope{desc, policy.NewEnvelope(
				devicePayload(userA, 1, descHash, cli.ref("laptop"), noiseKeyB64("laptop"), "laptop"),
				passkey.assert(devicePayload(userA, 1, descHash, cli.ref("laptop"), noiseKeyB64("laptop"), "laptop"), assertionOpts{}))},
			Expect: passkeyRootExpect{Reject: "device_prev_hash_mismatch"},
		},
		{
			Name: "rejected: unsigned implicit root that carries issuedAt",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{unsignedWithIssued, signedLink1},
			Expect: passkeyRootExpect{Reject: "document_invalid"},
		},
		{
			Name: "rejected: signed root document that names another user",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{policy.NewEnvelope(docB, passkey.assert(docB, assertionOpts{}))},
			Expect: passkeyRootExpect{Reject: "document_invalid"},
		},
		{
			Name: "rejected: signed root document signed by a passkey other than the one it names",
			Now:  nowString(), Verifier: verifier(), UserID: userA,
			Links:  []policy.Envelope{policy.NewEnvelope(rootDoc, other.assert(rootDoc, assertionOpts{}))},
			Expect: passkeyRootExpect{Reject: "signer_not_in_previous_set"},
		},
	}}
}
