package policy

import (
	"slices"
)

// TypeDeviceLink is the `type` of a device-link/1 document.
const TypeDeviceLink = "hsulab.device-link/1"

// DeviceLink adds one key to a user's signer chain (design doc section 4.2). It is signed by an
// existing chain key or passkey. The chain root (ChainSeq 0) is self-signed by its own key at
// first CLI sign-in.
type DeviceLink struct {
	Type     string    `json:"type"`
	UserID   string    `json:"userId"`
	ChainSeq uint64    `json:"chainSeq"`
	PrevHash string    `json:"prevHash"`
	NewKey   SignerRef `json:"newKey"`
	// NoiseKey is the X25519 static key (32 bytes, base64url) that a CLI device uses for Noise
	// (PROTOCOL.md Q4). Required when newKey is Ed25519, and forbidden for passkeys.
	NoiseKey string `json:"noiseKey,omitempty"`
	Label    string `json:"label"`
	// Kind is "" (a user device, the default) or "MACHINE": a link from the owner's chain to a
	// machine key and its Noise key, signed when enrollment is approved (PROTOCOL.md 12.2,
	// "Daemon-originated forwards"). A MACHINE key is never a signer for policies or links.
	Kind string `json:"kind,omitempty"`
}

// KindDevice and KindMachine are the DeviceLink kinds.
const (
	KindDevice  = ""
	KindMachine = "MACHINE"
)

// DeviceChain is a user's verified chain. Connect stores the links; the verifier (CLI or daemon
// that trusts the chain) rebuilds this state by replaying them.
type DeviceChain struct {
	UserID   string
	Length   uint64
	HeadHash string
	// Keys are the user's signing keys: the only keys that may sign links and policies.
	Keys []PinnedKey
	// Machines are the MACHINE-kind keys linked into the chain. They are recorded for the
	// owner's view and duplicate checks, never as signers.
	Machines []PinnedKey
	// pendingRoot is an implicit passkey root (chainSeq 0) that no verified link has followed yet.
	// It is the only signer for the next link, and it is not in Keys until that link is verified.
	pendingRoot *PinnedKey
}

// NewDeviceChain returns an empty chain for userID.
func NewDeviceChain(userID string) DeviceChain {
	return DeviceChain{UserID: userID}
}

// NewDeviceChainState rebuilds a chain from a stored snapshot. keys must be the active (unrevoked)
// keys, and the snapshot must come from links that already passed AcceptLink. Revoked keys must not
// be passed here, because AcceptLink trusts every key it is given.
func NewDeviceChainState(userID string, length uint64, headHash string, keys []PinnedKey) DeviceChain {
	return DeviceChain{UserID: userID, Length: length, HeadHash: headHash, Keys: slices.Clone(keys)}
}

// AcceptLink verifies the next link. The signer must be the new key itself for the CLI root, an
// existing chain key for every later link, and for the link after an implicit passkey root the passkey
// itself. A key can appear only once.
//
// Chain entry 0 may also be a passkey root (documents.go, passkeyroot.go): a signed hsulab.chain-root/1
// document, or the unsigned implicit root that Connect stores with the first link. The implicit root
// is pending until a verified link follows it.
func (c DeviceChain) AcceptLink(env Envelope, v Verifier) (DeviceLink, DeviceChain, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if isChainRootPayload(raw) {
		if len(env.Signatures) == 0 {
			next, err := c.acceptImplicitRoot(raw)
			return DeviceLink{}, next, err
		}
		_, next, err := c.AcceptRoot(env, v)
		return DeviceLink{}, next, err
	}
	if IsApprovalPayload(raw) {
		return c.acceptApprovalEntry(env, v)
	}
	var link DeviceLink
	if err := decodeStrict(raw, &link); err != nil {
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "device link: %v", err)
	}
	if link.Type != TypeDeviceLink {
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentTypeMismatch, "type %q", link.Type)
	}
	if link.UserID != c.UserID {
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "userId does not match the chain")
	}
	if link.ChainSeq != c.Length {
		return DeviceLink{}, DeviceChain{}, fail(CodeDeviceChainSeqMismatch, "chainSeq %d, expected %d", link.ChainSeq, c.Length)
	}
	if c.Length == 0 {
		if link.PrevHash != "" {
			return DeviceLink{}, DeviceChain{}, fail(CodeDevicePrevHashMismatch, "root prevHash must be empty")
		}
	} else if link.PrevHash != c.HeadHash {
		return DeviceLink{}, DeviceChain{}, fail(CodeDevicePrevHashMismatch, "prevHash does not match the chain head")
	}
	newKey, err := PinnedKeyFromRef(link.NewKey)
	if err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	if _, dup := findKey(c.Keys, newKey.ID); dup {
		return DeviceLink{}, DeviceChain{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	if _, dup := findKey(c.Machines, newKey.ID); dup {
		return DeviceLink{}, DeviceChain{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	if c.pendingRoot != nil && c.pendingRoot.ID == newKey.ID {
		return DeviceLink{}, DeviceChain{}, fail(CodeDeviceKeyDuplicate, "key already in the chain")
	}
	switch link.Kind {
	case KindDevice:
	case KindMachine:
		if newKey.Type != KeyTypeEd25519 || c.Length == 0 || c.pendingRoot != nil {
			return DeviceLink{}, DeviceChain{}, fail(CodeMachineLinkInvalid, "machine links are non-root Ed25519 links")
		}
	default:
		return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "device link kind %q", link.Kind)
	}
	switch newKey.Type {
	case KeyTypeEd25519:
		noise, err := DecodeBase64URL(link.NoiseKey)
		if err != nil || len(noise) != 32 {
			return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "CLI device links need a 32-byte noiseKey")
		}
	default:
		if link.NoiseKey != "" {
			return DeviceLink{}, DeviceChain{}, fail(CodeDocumentInvalid, "passkey links carry no noiseKey")
		}
	}
	signers := c.Keys
	if c.pendingRoot != nil {
		signers = []PinnedKey{*c.pendingRoot}
	}
	if link.Kind == KindMachine {
		// A machine link is signed by a user signing key and never adds one.
		if _, err := v.VerifyEnvelope(env, signers); err != nil {
			return DeviceLink{}, DeviceChain{}, err
		}
		next := DeviceChain{
			UserID:   c.UserID,
			Length:   c.Length + 1,
			HeadHash: HashBase64URL(raw),
			Keys:     slices.Clone(c.Keys),
			Machines: append(slices.Clone(c.Machines), newKey),
		}
		return link, next, nil
	}
	if c.Length == 0 {
		// The root is a CLI Ed25519 key that signs its own link at first sign-in.
		if newKey.Type != KeyTypeEd25519 {
			return DeviceLink{}, DeviceChain{}, fail(CodeDeviceKeyKindUnsupported, "chain root must be a CLI Ed25519 key")
		}
		signers = []PinnedKey{newKey}
	}
	if _, err := v.VerifyEnvelope(env, signers); err != nil {
		return DeviceLink{}, DeviceChain{}, err
	}
	next := DeviceChain{
		UserID:   c.UserID,
		Length:   c.Length + 1,
		HeadHash: HashBase64URL(raw),
		Keys:     append(slices.Clone(c.Keys), newKey),
		Machines: slices.Clone(c.Machines),
	}
	if c.pendingRoot != nil {
		// The implicit root becomes a member only now, through the link it signed.
		next.Keys = append([]PinnedKey{*c.pendingRoot}, next.Keys...)
	}
	return link, next, nil
}
