package main

import (
	"encoding/json"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
)

// approvalFile is the enrollment-approval suite (PROTOCOL.md 12.1a, "Design: enrollment approval bundle").
type approvalFile struct {
	Format string         `json:"format"`
	Suite  string         `json:"suite"`
	Cases  []approvalCase `json:"cases"`
}

type approvalCase struct {
	Name     string               `json:"name"`
	Now      string               `json:"now"`
	Verifier verifierJSON         `json:"verifier"`
	Pins     []policy.SignerChain `json:"pins"`
	Revoked  []approvalRevoked    `json:"revokedDeviceKeys"`
	Envelope policy.Envelope      `json:"envelope"`
	Expect   expectJSON           `json:"expect"`
}

// approvalRevoked is a device key revoked at a chain length (the chain positions it may still sign at are below it).
type approvalRevoked struct {
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
}

// genesisFor builds the embedded genesis (version 1) for userA's approval, pinning signers.
func genesisFor(owner string, signers []policy.SignerChain) policy.MachinePolicy {
	return policy.MachinePolicy{
		Type:          policy.TypeMachinePolicy,
		MachineID:     machineID,
		MachineKeyID:  machineKey().pin.ID,
		NoiseKeyID:    policy.KeyIDFor(label("noise: machine")),
		OwnerUserID:   owner,
		Version:       1,
		PrevHash:      "",
		Kind:          "PERSONAL",
		Signers:       signers,
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{},
		Grants:        []policy.Grant{},
		IssuedAt:      policy.NewTimestamp(issuedAt),
	}
}

// machineLinkFor is the MACHINE link of this machine at chain position seq, after a chain head prev.
func machineLinkFor(seq uint64, prev string) policy.DeviceLink {
	return policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userA, ChainSeq: seq, PrevHash: prev,
		NewKey: machineKey().pin.Ref("machine"), NoiseKey: noiseKeyB64("machine"), Label: "edge", Kind: policy.KindMachine,
	}
}

// headOf is the chain head hash of a list of links (the hash of the last link's payload).
func headOf(links []policy.Envelope) string {
	raw, err := policy.DecodeBase64URL(links[len(links)-1].Payload)
	must(err)
	return policy.HashBase64URL(raw)
}

// approvalEnvelope signs the bundle with signer and attaches the chain proof links (nil for no proof).
func approvalEnvelope(signer keyPair, genesis policy.MachinePolicy, link policy.DeviceLink, proofLinks []policy.Envelope) policy.Envelope {
	payload, err := policy.NewApprovalPayload(genesis, link)
	must(err)
	env := policy.NewEnvelope(payload, signer.sign(payload))
	if len(proofLinks) > 0 {
		env.Chains = []policy.ChainProof{{Links: proofLinks}}
	}
	return env
}

// genesisHash is the head hash of version 1: HashBase64URL of the genesis document's JCS bytes.
func genesisHash(g policy.MachinePolicy) string {
	canonical, err := jcs.Marshal(g)
	must(err)
	return policy.HashBase64URL(canonical)
}

// approvalVectors builds the enrollment-approval suite on the userA chain: root CLI key (0), laptop (1), passkey (2).
func approvalVectors() approvalFile {
	root := ed25519Key("approval root A")
	laptop := ed25519Key("approval laptop A")
	outsider := ed25519Key("approval outsider")
	passkey := es256Passkey("approval passkey A")
	chainA := newUserChain(userA, root, "approval root A")
	chainA.add(root, laptop, "approval laptop A")
	chainA.add(laptop, passkey, "approval passkey A")
	links := chainA.links
	pinA := policy.SignerChain{UserID: userA, RootKeyID: root.pin.ID}
	pinB := policy.SignerChain{UserID: userB, RootKeyID: ed25519Key("approval root B").pin.ID}
	pins := []policy.SignerChain{pinA}
	g := genesisFor(userA, pins)
	acceptHash := genesisHash(g)
	at := nowString()
	v := verifier()

	laptopLink := machineLinkFor(2, headOf(links[:2]))
	passkeyLink := machineLinkFor(3, headOf(links[:3]))

	// Two signatures: the same bundle signed by the laptop and the passkey.
	twoSigs := approvalEnvelope(laptop, g, laptopLink, links[:2])
	payloadTwo := twoSigs.Payload
	raw, err := policy.DecodeBase64URL(payloadTwo)
	must(err)
	twoSigs.Signatures = append(twoSigs.Signatures, passkey.sign(raw))

	// Tampered: the signature covers the original bundle, the payload is changed afterwards.
	tampered := approvalEnvelope(laptop, g, laptopLink, links[:2])
	g2 := g
	g2.IssuedAt = policy.NewTimestamp(issuedAt.AddDate(0, 0, -1))
	changed, err := policy.NewApprovalPayload(g2, laptopLink)
	must(err)
	tampered.Payload = policy.EncodeBase64URL(changed)

	// Not canonical: the same bundle pretty-printed, signed as is.
	pretty, err := json.MarshalIndent(policy.EnrollmentApproval{Type: policy.TypeEnrollmentApproval, Genesis: g, MachineLink: laptopLink}, "", "  ")
	must(err)
	prettyEnv := policy.NewEnvelope(pretty, laptop.sign(pretty))
	prettyEnv.Chains = []policy.ChainProof{{Links: links[:2]}}

	version2 := g
	version2.Version = 2
	noiseMismatch := g
	noiseMismatch.NoiseKeyID = policy.KeyIDFor(label("noise: other machine"))
	otherOwner := g
	otherOwner.OwnerUserID = userB
	bothSigners := g
	bothSigners.Signers = []policy.SignerChain{pinA, pinB}
	badSeq := machineLinkFor(1, headOf(links[:1]))
	badPrev := machineLinkFor(2, headOf(links[:1]))
	notMachine := laptopLink
	notMachine.Kind = ""
	dupKey := machineLinkFor(2, headOf(links[:2]))
	dupKey.NewKey = laptop.pin.Ref("machine")

	// Revocation: the laptop is revoked at chain length 2, the link sits at 2, so the signature is refused. At 5 it still
	// stood when the link was made, so the approval is accepted.
	revokedAt := []approvalRevoked{{KeyID: laptop.pin.ID, RevokedAtChainSeq: 2}}
	revokedLater := []approvalRevoked{{KeyID: laptop.pin.ID, RevokedAtChainSeq: 5}}

	return approvalFile{Format: formatName, Suite: "enrollment-approval", Cases: []approvalCase{
		{
			Name: "approval signed by a CLI device key at the chain head", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, g, laptopLink, links[:2]), Expect: expectJSON{Accept: true, HeadHash: acceptHash},
		},
		{
			Name: "approval signed by a passkey at the chain head", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(passkey, g, passkeyLink, links), Expect: expectJSON{Accept: true, HeadHash: acceptHash},
		},
		{
			Name: "approval: signer revoked after the link position is still valid", Now: at, Verifier: v, Pins: pins,
			Revoked: revokedLater, Envelope: approvalEnvelope(laptop, g, laptopLink, links[:2]), Expect: expectJSON{Accept: true, HeadHash: acceptHash},
		},
		{
			Name: "approval: signer key is outside the pinned chain", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(outsider, g, laptopLink, links[:2]), Expect: expectJSON{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "approval: signer's chain root is not pinned", Now: at, Verifier: v, Pins: []policy.SignerChain{pinB},
			Envelope: approvalEnvelope(laptop, g, laptopLink, links[:2]), Expect: expectJSON{Reject: "signer_not_in_previous_set"},
		},
		{
			Name: "approval: two signatures", Now: at, Verifier: v, Pins: pins,
			Envelope: twoSigs, Expect: expectJSON{Reject: "enrollment_approval_invalid"},
		},
		{
			Name: "approval: payload changed after signing", Now: at, Verifier: v, Pins: pins,
			Envelope: tampered, Expect: expectJSON{Reject: "signature_invalid"},
		},
		{
			Name: "approval: payload is not canonical JCS", Now: at, Verifier: v, Pins: pins,
			Envelope: prettyEnv, Expect: expectJSON{Reject: "payload_not_canonical"},
		},
		{
			Name: "approval: genesis is not version 1", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, version2, laptopLink, links[:2]), Expect: expectJSON{Reject: "enrollment_approval_invalid"},
		},
		{
			Name: "approval: genesis noiseKeyId is another machine's", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, noiseMismatch, laptopLink, links[:2]), Expect: expectJSON{Reject: "machine_key_mismatch"},
		},
		{
			Name: "approval: genesis owner is another user", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, otherOwner, laptopLink, links[:2]), Expect: expectJSON{Reject: "owner_mismatch"},
		},
		{
			Name: "approval: genesis signers differ from the pinned set", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, bothSigners, laptopLink, links[:2]), Expect: expectJSON{Reject: "enrollment_approval_invalid"},
		},
		{
			Name: "approval: MACHINE link chainSeq is not the chain length", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, g, badSeq, links[:2]), Expect: expectJSON{Reject: "device_chain_seq_mismatch"},
		},
		{
			Name: "approval: MACHINE link prevHash is not the chain head", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, g, badPrev, links[:2]), Expect: expectJSON{Reject: "device_prev_hash_mismatch"},
		},
		{
			Name: "approval: embedded link is not a MACHINE link", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, g, notMachine, links[:2]), Expect: expectJSON{Reject: "machine_link_invalid"},
		},
		{
			Name: "approval: machine key is already in the chain", Now: at, Verifier: v, Pins: pins,
			Envelope: approvalEnvelope(laptop, g, dupKey, links[:2]), Expect: expectJSON{Reject: "device_key_duplicate"},
		},
		{
			Name: "approval: signer revoked at the link position", Now: at, Verifier: v, Pins: pins,
			Revoked: revokedAt, Envelope: approvalEnvelope(laptop, g, laptopLink, links[:2]), Expect: expectJSON{Reject: "signer_revoked"},
		},
	}}
}
