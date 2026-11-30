package policy

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
)

// TypeEnrollmentApproval is the `type` of an enrollment approval bundle (PROTOCOL.md 12.1a, "Design: enrollment
// approval bundle"). One signature by a chain key covers the genesis document and the MACHINE link together.
const TypeEnrollmentApproval = "hsulab.enrollment-approval/1"

// EnrollmentApproval is the bundle a user signs to enroll a machine. The genesis (version 1 of the machine
// policy) and the MACHINE device link are embedded as plain objects: they carry no signatures of their own.
type EnrollmentApproval struct {
	Type        string        `json:"type"`
	Genesis     MachinePolicy `json:"genesis"`
	MachineLink DeviceLink    `json:"machineLink"`
}

// VerifiedApproval is a bundle that passed AcceptApproval.
type VerifiedApproval struct {
	Genesis     MachinePolicy
	MachineLink DeviceLink
	// HeadHash is the hash of the genesis document, the head of version 1 (JCS of the genesis object).
	HeadHash string
	// Signer is the chain key that signed the bundle.
	Signer PinnedKey
}

// NewApprovalPayload returns the canonical JCS bytes of the bundle that the approver signs. The genesis and the link
// must already be consistent (for example, the link names the machine key in genesis.machineKeyId).
func NewApprovalPayload(genesis MachinePolicy, link DeviceLink) ([]byte, error) {
	return jcs.Marshal(EnrollmentApproval{Type: TypeEnrollmentApproval, Genesis: genesis, MachineLink: link})
}

// IsApprovalPayload reports whether raw is an enrollment approval bundle (by its `type`).
func IsApprovalPayload(raw []byte) bool {
	var head struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(raw, &head) == nil && head.Type == TypeEnrollmentApproval
}

// approvalRaw are the canonical bytes of the two embedded documents. The whole payload is canonical, so each
// embedded object is canonical too: the genesis hash and the MACHINE link's chain hash are HashBase64URL of these.
type approvalRaw struct {
	genesis     []byte
	machineLink []byte
}

// parseApproval decodes a bundle strictly and returns the embedded documents' canonical bytes with it.
func parseApproval(payload []byte) (EnrollmentApproval, approvalRaw, error) {
	var a EnrollmentApproval
	if err := decodeStrict(payload, &a); err != nil {
		return EnrollmentApproval{}, approvalRaw{}, fail(CodeApprovalInvalid, "enrollment approval: %v", err)
	}
	if a.Type != TypeEnrollmentApproval {
		return EnrollmentApproval{}, approvalRaw{}, fail(CodeDocumentTypeMismatch, "type %q", a.Type)
	}
	var raw struct {
		Genesis     json.RawMessage `json:"genesis"`
		MachineLink json.RawMessage `json:"machineLink"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil || len(raw.Genesis) == 0 || len(raw.MachineLink) == 0 {
		return EnrollmentApproval{}, approvalRaw{}, fail(CodeApprovalInvalid, "enrollment approval needs genesis and machineLink")
	}
	return a, approvalRaw{genesis: []byte(raw.Genesis), machineLink: []byte(raw.MachineLink)}, nil
}

// checkMachineEntry checks the MACHINE link as the next entry of chain c, as if the link were signed by a key of c at
// the position. It returns the machine key.
func (c DeviceChain) checkMachineEntry(link DeviceLink) (PinnedKey, error) {
	if link.Type != TypeDeviceLink {
		return PinnedKey{}, fail(CodeDocumentTypeMismatch, "machine link type %q", link.Type)
	}
	if link.Kind != KindMachine {
		return PinnedKey{}, fail(CodeMachineLinkInvalid, "the link is not a MACHINE link")
	}
	if link.UserID != c.UserID {
		return PinnedKey{}, fail(CodeDocumentInvalid, "machine link userId does not match the chain")
	}
	if c.Length == 0 || c.pendingRoot != nil {
		return PinnedKey{}, fail(CodeMachineLinkInvalid, "machine links follow a chain root")
	}
	if link.ChainSeq != c.Length {
		return PinnedKey{}, fail(CodeDeviceChainSeqMismatch, "machine link chainSeq %d, expected %d", link.ChainSeq, c.Length)
	}
	if link.PrevHash != c.HeadHash {
		return PinnedKey{}, fail(CodeDevicePrevHashMismatch, "machine link prevHash does not match the chain head")
	}
	machineKey, err := PinnedKeyFromRef(link.NewKey)
	if err != nil {
		return PinnedKey{}, err
	}
	if machineKey.Type != KeyTypeEd25519 {
		return PinnedKey{}, fail(CodeMachineLinkInvalid, "a machine key is Ed25519")
	}
	noise, err := DecodeBase64URL(link.NoiseKey)
	if err != nil || len(noise) != 32 {
		return PinnedKey{}, fail(CodeDocumentInvalid, "machine links need a 32-byte noiseKey")
	}
	if _, dup := findKey(c.Keys, machineKey.ID); dup {
		return PinnedKey{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	if _, dup := findKey(c.Machines, machineKey.ID); dup {
		return PinnedKey{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	return machineKey, nil
}

// acceptApprovalEntry is DeviceChain.AcceptLink for a bundle that sits in the chain as a MACHINE entry. The
// bundle must be signed by a key of this chain, so it is checked as if it were that key's MACHINE link at the
// position: the signature, the genesis against the chain user, and the link's position (PROTOCOL.md 12.1a). It
// returns the inner MACHINE link.
func (c DeviceChain) acceptApprovalEntry(env Envelope, v Verifier) (DeviceLink, DeviceChain, error) {
	if len(env.Signatures) != 1 {
		return DeviceLink{}, DeviceChain{}, fail(CodeApprovalInvalid, "an approval carries exactly one signature, got %d", len(env.Signatures))
	}
	payload, err := decodePayloadBytes(env)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	a, raw, err := parseApproval(payload)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if _, err := v.VerifyEnvelope(env, c.Keys); err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	machine, err := c.checkMachineEntry(a.MachineLink)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if err := checkGenesis(a.Genesis, a.MachineLink, c.UserID, nil); err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	next := DeviceChain{
		UserID:   c.UserID,
		Length:   c.Length + 1,
		HeadHash: HashBase64URL(raw.machineLink),
		Keys:     slices.Clone(c.Keys),
		Machines: append(slices.Clone(c.Machines), machine),
	}
	return a.MachineLink, next, nil
}

// checkGenesis validates the embedded genesis as version 1 of the link's machine. owner is the chain user that
// approved it. pins, when not nil, is the exact signer set the genesis must pin.
func checkGenesis(g MachinePolicy, link DeviceLink, owner string, pins []SignerChain) error {
	if g.Type != TypeMachinePolicy {
		return fail(CodeDocumentTypeMismatch, "genesis type %q", g.Type)
	}
	if g.Version != 1 || g.PrevHash != "" {
		return fail(CodeApprovalInvalid, "genesis must be version 1 with an empty prevHash")
	}
	if err := g.Validate(); err != nil {
		return err
	}
	if g.OwnerUserID != owner {
		return fail(CodeOwnerMismatch, "ownerUserId must be the approving user")
	}
	machineKey, err := PinnedKeyFromRef(link.NewKey)
	if err != nil {
		return err
	}
	noise, err := DecodeBase64URL(link.NoiseKey)
	if err != nil {
		return fail(CodeDocumentInvalid, "machine noiseKey is not base64url")
	}
	if g.MachineKeyID != machineKey.ID {
		return fail(CodeMachineKeyMismatch, "genesis machineKeyId is not the MACHINE link's key")
	}
	if g.NoiseKeyID != KeyIDFor(noise) {
		return fail(CodeMachineKeyMismatch, "genesis noiseKeyId is not the MACHINE link's noise key")
	}
	if pins != nil && !sameSignerSet(g.Signers, pins) {
		return fail(CodeApprovalInvalid, "genesis signers are not the pinned signer set")
	}
	return nil
}

// sameSignerSet reports whether two signer sets name the same users and chain roots.
func sameSignerSet(a, b []SignerChain) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// AcceptApproval verifies an enrollment approval bundle against the pinned signer chains (PROTOCOL.md 12.1a).
// The bundle must carry exactly one signature, by a key that is an active member at the head of a proven chain
// whose root is pinned. The MACHINE link must sit at that chain's next position, and the genesis must be version 1
// for that machine with exactly the pinned signers. A zero now skips the time checks (used when a stored bundle
// is re-verified).
func (v Verifier) AcceptApproval(env Envelope, pins []SignerChain, revoked map[string]uint64, now time.Time) (VerifiedApproval, error) {
	if err := validateSignerChains(pins); err != nil {
		return VerifiedApproval{}, err
	}
	if len(env.Signatures) != 1 {
		return VerifiedApproval{}, fail(CodeApprovalInvalid, "an approval carries exactly one signature, got %d", len(env.Signatures))
	}
	if len(env.Chains) > MaxChainProofs {
		return VerifiedApproval{}, fail(CodeDocumentInvalid, "more than %d chain proofs", MaxChainProofs)
	}
	payload, err := decodePayloadBytes(env)
	if err != nil {
		return VerifiedApproval{}, err
	}
	a, raw, err := parseApproval(payload)
	if err != nil {
		return VerifiedApproval{}, err
	}
	signerID := env.Signatures[0].KeyID
	var chain *DeviceChain
	for _, proof := range env.Chains {
		if len(proof.Links) == 0 || len(proof.Links) > MaxChainLinks {
			return VerifiedApproval{}, fail(CodeDocumentInvalid, "chain proof must have 1 to %d links", MaxChainLinks)
		}
		state, err := v.replayState("", proof.Links, revoked)
		if err != nil {
			return VerifiedApproval{}, err
		}
		if rootPinned(pins, state.UserID, state.Keys[0].ID) {
			if _, ok := findKey(state.Keys, signerID); ok {
				chain = &state
				break
			}
		}
	}
	if chain == nil {
		return VerifiedApproval{}, fail(CodeSignerNotInPreviousSet, "signing key %s is not in a pinned chain", signerID)
	}
	// A revoked key may not sign at or after its revocation position: the MACHINE link is the signature's position.
	if at, bad := revoked[signerID]; bad && a.MachineLink.ChainSeq >= at {
		return VerifiedApproval{}, fail(CodeSignerRevoked, "signing key %s was revoked at chain length %d", signerID, at)
	}
	signer, _ := findKey(chain.Keys, signerID)
	if err := v.VerifyPayload(payload, env.Signatures, []PinnedKey{signer}); err != nil {
		return VerifiedApproval{}, err
	}
	if _, err := chain.checkMachineEntry(a.MachineLink); err != nil {
		return VerifiedApproval{}, err
	}
	if err := checkGenesis(a.Genesis, a.MachineLink, chain.UserID, pins); err != nil {
		return VerifiedApproval{}, err
	}
	if !now.IsZero() {
		if a.Genesis.IssuedAt.After(now.Add(MaxClockSkew)) {
			return VerifiedApproval{}, fail(CodeIssuedInFuture, "issuedAt is ahead of the clock")
		}
		for _, g := range a.Genesis.Grants {
			if g.ExpiresAt != nil && g.ExpiresAt.Before(now.Add(-MaxClockSkew)) {
				return VerifiedApproval{}, fail(CodeGrantExpired, "grant %s expired", g.ID)
			}
		}
	}
	return VerifiedApproval{
		Genesis:     a.Genesis,
		MachineLink: a.MachineLink,
		HeadHash:    HashBase64URL(raw.genesis),
		Signer:      signer,
	}, nil
}

// AcceptApproval installs the bundle as version 1 of the machine. The state must be empty (version 0), its signers
// are the confirmed pins, and the bundle is verified against them. On success it returns the document and the next state.
func (s MachineState) AcceptApproval(env Envelope, v Verifier, now time.Time) (MachinePolicy, MachineState, error) {
	if s.Version != 0 {
		return MachinePolicy{}, MachineState{}, fail(CodePolicyRollback, "an enrollment approval is version 1 and the chain is at %d", s.Version)
	}
	ap, err := v.AcceptApproval(env, s.Signers, s.RevokedKeys, now)
	if err != nil {
		return MachinePolicy{}, MachineState{}, err
	}
	g := ap.Genesis
	if g.MachineKeyID != s.MachineKeyID {
		return MachinePolicy{}, MachineState{}, fail(CodeMachineKeyMismatch, "machineKeyId is not the machine key")
	}
	if s.MachineID != "" && g.MachineID != s.MachineID {
		return MachinePolicy{}, MachineState{}, fail(CodeDocumentMachineMismatch, "machineId %s", g.MachineID)
	}
	next := MachineState{
		MachineID:    g.MachineID,
		MachineKeyID: s.MachineKeyID,
		OwnerUserID:  g.OwnerUserID,
		Version:      1,
		HeadHash:     ap.HeadHash,
		Signers:      slices.Clone(g.Signers),
		Revoked:      s.Revoked,
		RevokedKeys:  s.RevokedKeys,
		MachineKey:   s.MachineKey,
	}
	return g, next, nil
}

// VerifyGenesisBundle verifies a stored or forwarded bundle against the signer set it embeds (a target machine's
// genesis, PROTOCOL.md S6). Callers that also know the pinned signers should use AcceptApproval.
func (v Verifier) VerifyGenesisBundle(env Envelope, revoked map[string]uint64) (VerifiedApproval, error) {
	payload, err := decodePayloadBytes(env)
	if err != nil {
		return VerifiedApproval{}, err
	}
	a, _, err := parseApproval(payload)
	if err != nil {
		return VerifiedApproval{}, err
	}
	if len(a.Genesis.Signers) == 0 {
		return VerifiedApproval{}, fail(CodeDocumentInvalid, "genesis pins no signers")
	}
	return v.AcceptApproval(env, a.Genesis.Signers, revoked, time.Time{})
}

// MachinePolicyOf returns the machine-policy document carried by a payload: a version document, or the genesis
// inside an enrollment approval bundle (version 1). Stored-policy readers use it so version 1 reads the same way
// whichever form it was stored in.
func MachinePolicyOf(payload []byte) (MachinePolicy, error) {
	if IsApprovalPayload(payload) {
		a, _, err := parseApproval(payload)
		return a.Genesis, err
	}
	var doc MachinePolicy
	err := json.Unmarshal(payload, &doc)
	return doc, err
}

// ChainEntryHash returns the chain head hash of a chain entry's payload: the hash of the device link it carries. For an
// enrollment approval bundle that is its embedded MACHINE link, not the bundle (PROTOCOL.md 12.1a).
func ChainEntryHash(payload []byte) (string, error) {
	if !IsApprovalPayload(payload) {
		return HashBase64URL(payload), nil
	}
	var b struct {
		MachineLink json.RawMessage `json:"machineLink"`
	}
	if err := json.Unmarshal(payload, &b); err != nil {
		return "", err
	}
	return HashBase64URL(b.MachineLink), nil
}
