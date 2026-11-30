package policy

import (
	"regexp"
	"time"
)

// TypePortalKeyPin is the `type` of a hsulab.portal-key-pin/1 document.
const TypePortalKeyPin = "hsulab.portal-key-pin/1"

// MaxPortalKeyPins bounds the key IDs in one pin document. Portal keeps at most 14 stream keys
// (current, next and predecessors), so 16 leaves room for an emergency re-pin.
const MaxPortalKeyPins = 16

// kidPattern matches a Portal stream key ID, e.g. "sha256:<hex>" in streamKeys.kid.
var kidPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// PortalKeyPin is the emergency re-pin of the Portal stream keys a machine accepts for role and admin
// decisions (PROTOCOL.md 12.1a, "Portal stream-key rotation"). It is signed by a policy signer of the
// machine, so it applies to every machine of that signer. It names no machine, because the same
// signer decision covers all of them; each daemon verifies it against its own pinned signers.
type PortalKeyPin struct {
	Type     string    `json:"type"`
	Kids     []string  `json:"kids"`
	IssuedAt Timestamp `json:"issuedAt"`
}

// AcceptPortalKeyPin verifies a pin document against the machine's current signer set and clock. The
// caller decides whether a pin with an older issuedAt than the stored one is a rollback.
func AcceptPortalKeyPin(env Envelope, state MachineState, v Verifier, now time.Time) (PortalKeyPin, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return PortalKeyPin{}, err
	}
	var doc PortalKeyPin
	if err := decodeStrict(raw, &doc); err != nil {
		return PortalKeyPin{}, fail(CodePortalKeyPinInvalid, "portal key pin: %v", err)
	}
	if doc.Type != TypePortalKeyPin {
		return PortalKeyPin{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if err := doc.Validate(); err != nil {
		return PortalKeyPin{}, err
	}
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return PortalKeyPin{}, fail(CodeIssuedInFuture, "issuedAt is ahead of the clock")
	}
	if _, err := v.VerifySigners(env, state.Signers, state.RevokedKeys); err != nil {
		return PortalKeyPin{}, err
	}
	return doc, nil
}

// Validate checks the structure of a pin document, independent of signatures.
func (d PortalKeyPin) Validate() error {
	if d.IssuedAt.IsZero() {
		return fail(CodePortalKeyPinInvalid, "issuedAt is required")
	}
	if len(d.Kids) == 0 || len(d.Kids) > MaxPortalKeyPins {
		return fail(CodePortalKeyPinInvalid, "kids must hold 1 to %d entries", MaxPortalKeyPins)
	}
	seen := map[string]bool{}
	for _, k := range d.Kids {
		if !kidPattern.MatchString(k) || seen[k] {
			return fail(CodePortalKeyPinInvalid, "kid %q", k)
		}
		seen[k] = true
	}
	return nil
}
