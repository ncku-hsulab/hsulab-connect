package policy

import (
	"time"
)

// TypeAccountRemoval is the `type` of a hsulab.account-removal/1 document.
const TypeAccountRemoval = "hsulab.account-removal/1"

// MaxAccountRemovalAge bounds how old a removal document may be when it is accepted. Connect queues a
// removal for up to this long until the machine is online (PROTOCOL.md 12.1a, T-B2 follow-ups). A removal
// deletes accounts and possibly home directories, so the daemon also keeps a single-use set of removalId.
const MaxAccountRemovalAge = 24 * time.Hour

// MaxAccountRemovals bounds the accounts in one removal document.
const MaxAccountRemovals = 32

// AccountRemoval asks hsulabd to delete local accounts on a machine, optionally with their home
// directories. It is signed by a policy signer of the machine (the pinned chains of the current
// version), so Connect and Portal cannot produce one.
type AccountRemoval struct {
	Type      string           `json:"type"`
	RemovalID string           `json:"removalId"`
	MachineID string           `json:"machineId"`
	Accounts  []AccountRemoved `json:"accounts"`
	IssuedAt  Timestamp        `json:"issuedAt"`
}

// AccountRemoved is one local account to delete.
type AccountRemoved struct {
	Username   string `json:"username"`
	RemoveHome bool   `json:"removeHome"`
}

// AcceptAccountRemoval verifies a removal document against the machine's current signer set
// (state.Signers, with the device-link chain proofs carried by the envelope) and its clock.
func AcceptAccountRemoval(env Envelope, state MachineState, v Verifier, now time.Time) (AccountRemoval, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return AccountRemoval{}, err
	}
	var doc AccountRemoval
	if err := decodeStrict(raw, &doc); err != nil {
		return AccountRemoval{}, fail(CodeAccountRemovalInvalid, "account removal: %v", err)
	}
	if doc.Type != TypeAccountRemoval {
		return AccountRemoval{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if doc.MachineID != state.MachineID {
		return AccountRemoval{}, fail(CodeDocumentMachineMismatch, "machineId %s", doc.MachineID)
	}
	if err := doc.Validate(); err != nil {
		return AccountRemoval{}, err
	}
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return AccountRemoval{}, fail(CodeIssuedInFuture, "issuedAt is ahead of the clock")
	}
	if now.Sub(doc.IssuedAt.Time) > MaxAccountRemovalAge {
		return AccountRemoval{}, fail(CodeAccountRemovalStale, "issuedAt is older than %s", MaxAccountRemovalAge)
	}
	if _, err := v.VerifySigners(env, state.Signers, state.RevokedKeys); err != nil {
		return AccountRemoval{}, err
	}
	return doc, nil
}

// Validate checks the structure of a removal document, independent of signatures.
func (d AccountRemoval) Validate() error {
	if !uuidPattern.MatchString(d.RemovalID) {
		return fail(CodeAccountRemovalInvalid, "removalId must be a UUID")
	}
	if d.IssuedAt.IsZero() {
		return fail(CodeAccountRemovalInvalid, "issuedAt is required")
	}
	if len(d.Accounts) == 0 || len(d.Accounts) > MaxAccountRemovals {
		return fail(CodeAccountRemovalInvalid, "accounts must hold 1 to %d entries", MaxAccountRemovals)
	}
	seen := map[string]bool{}
	for _, a := range d.Accounts {
		if !accountPattern.MatchString(a.Username) || seen[a.Username] {
			return fail(CodeAccountRemovalInvalid, "account %q", a.Username)
		}
		seen[a.Username] = true
	}
	return nil
}
