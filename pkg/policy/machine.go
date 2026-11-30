package policy

import (
	"crypto/ed25519"
	"maps"
	"regexp"
	"slices"
	"time"
)

// TypeMachinePolicy is the `type` of a machine-policy/1 document.
const TypeMachinePolicy = "hsulab.machine-policy/1"

var (
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	labelPattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	accountPattern  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	validPerms      = []string{"VIEW", "FORWARD", "SSH"}
	validProtocols  = []string{"TCP", "HTTP", "UDP"}
	validKinds      = []string{"PERSONAL", "LAB"}
	validGranteeTyp = []string{"user", "role"}
	keyIDPattern    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// MachinePolicy is the machine-policy/1 document (design doc section 4.2). Arrays are always
// present in signed form: an absent or null array is rejected by Validate.
//
// Signers pin user device-link chains, not single keys (PROTOCOL.md section 4.1). MachineKeyID is
// the key ID of the machine key and NoiseKeyID the key ID of the machine's X25519 Noise key. Both
// are present in every version and must match the chain state (version 1 is the genesis).
type MachinePolicy struct {
	Type         string `json:"type"`
	MachineID    string `json:"machineId"`
	MachineKeyID string `json:"machineKeyId"`
	NoiseKeyID   string `json:"noiseKeyId"`
	// OwnerUserID is the Portal user who owns the machine. Version 1 (genesis) fixes it and every
	// later version must repeat it unchanged (PROTOCOL.md 12.1, "Genesis owner").
	OwnerUserID   string        `json:"ownerUserId"`
	Version       uint64        `json:"version"`
	PrevHash      string        `json:"prevHash"`
	Kind          string        `json:"kind"`
	Signers       []SignerChain `json:"signers"`
	AdminsAllowed AdminsAllowed `json:"adminsAllowed"`
	SSH           SSHPolicy     `json:"ssh"`
	Services      []Service     `json:"services"`
	OwnerAnyPort  bool          `json:"ownerAnyPort"`
	Grants        []Grant       `json:"grants"`
	IssuedAt      Timestamp     `json:"issuedAt"`
}

// AdminsAllowed is what administrators may do on the machine. An empty SSHAccounts means none.
type AdminsAllowed struct {
	Tunnel      bool     `json:"tunnel"`
	SSHAccounts []string `json:"sshAccounts"`
}

// SSHPolicy configures SSH on the machine.
type SSHPolicy struct {
	Enabled      bool         `json:"enabled"`
	PortalCert   bool         `json:"portalCert"`
	AccountMap   []AccountMap `json:"accountMap"`
	SharedServer SharedServer `json:"sharedServer"`
}

// AccountMap maps a grantee to the local accounts it may log in as with Portal certificates.
type AccountMap struct {
	Grantee  Grantee  `json:"grantee"`
	Accounts []string `json:"accounts"`
}

// SharedServer enables creating missing local accounts (Linux only) with fixed groups.
type SharedServer struct {
	Enabled bool     `json:"enabled"`
	Groups  []string `json:"groups"`
}

// Service is a service the owner published on the machine.
type Service struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	// PublicRoute allows a public app route to target this service (D12). hsulabd refuses
	// HTTP_ROUTE streams for services where it is false.
	PublicRoute bool `json:"publicRoute"`
}

// Grantee is a Portal user or role.
//
// A user grantee pins the user's device-chain root (`chainRootKeyId`), so the grant names one
// person's chain and stays bound to it. A role grantee carries no chain root.
type Grantee struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	// ChainRootKeyID is required for user grantees and must be absent for role grantees.
	ChainRootKeyID string `json:"chainRootKeyId,omitempty"`
}

// Grant is one access grant. DeviceKey binds a request-based grant to a device key.
type Grant struct {
	ID          string     `json:"id"`
	Grantee     Grantee    `json:"grantee"`
	Permissions []string   `json:"permissions"`
	SSHAccounts []string   `json:"sshAccounts"`
	DeviceKey   string     `json:"deviceKey,omitempty"` // key ID of the device the grant is bound to
	ExpiresAt   *Timestamp `json:"expiresAt,omitempty"`
}

// MachineState is the verifier's view of a machine's policy chain: the machine key it belongs to,
// the last accepted version, its head hash, the pinned signer chains that may sign the next
// version, every grant ID ever revoked (revoked grants never resurrect) and the device key IDs
// revoked so far.
type MachineState struct {
	MachineID    string
	MachineKeyID string
	// OwnerUserID is fixed by the genesis document. It is empty before version 1 is accepted.
	OwnerUserID string
	Version     uint64
	HeadHash    string
	Signers     []SignerChain
	Revoked     map[string]struct{}
	// RevokedKeys maps revoked device key IDs to their revokedAtChainSeq.
	RevokedKeys map[string]uint64
	// MachineKey is the machine's own Ed25519 key, pinned when the state is loaded (WithMachineKey). Only a
	// pinned machine key is trusted to sign a policy: that is the local reset-lock path (I4 follow-ups),
	// where a version signed by the machine key re-pins the signer chains after a chain reset. The zero
	// value trusts no machine key.
	MachineKey PinnedKey
}

// WithMachineKey pins the machine's own Ed25519 public key. It must hash to MachineKeyID.
func (s MachineState) WithMachineKey(pub ed25519.PublicKey) (MachineState, error) {
	if len(pub) != ed25519.PublicKeySize || KeyIDFor(pub) != s.MachineKeyID {
		return s, fail(CodeKeyInvalid, "machine public key does not match machineKeyId")
	}
	s.MachineKey = PinnedKey{ID: s.MachineKeyID, Type: KeyTypeEd25519, Public: pub}
	return s, nil
}

// SignedByMachineKey reports whether env carries a signature by the machine's own key ID. Such a version
// is a local reset-lock version; the verifier still checks the signature itself.
func (s MachineState) SignedByMachineKey(env Envelope) bool {
	for _, sig := range env.Signatures {
		if sig.KeyID == s.MachineKeyID {
			return true
		}
	}
	return false
}

// NewMachineState starts a chain at version 0. machineKeyID is the key ID of the machine's own key;
// genesisSigners are the chains the enrolment pins (confirmed by the user before version 1 is
// accepted).
func NewMachineState(machineID, machineKeyID string, genesisSigners []SignerChain) MachineState {
	return MachineState{
		MachineID:    machineID,
		MachineKeyID: machineKeyID,
		Signers:      slices.Clone(genesisSigners),
		Revoked:      map[string]struct{}{},
		RevokedKeys:  map[string]uint64{},
	}
}

// WithRevocation records a grant ID revoked by Portal through the relay revocation feed.
// It returns a copy so earlier states stay unchanged.
func (s MachineState) WithRevocation(grantID string) MachineState {
	next := s
	next.Revoked = maps.Clone(s.Revoked)
	if next.Revoked == nil {
		next.Revoked = map[string]struct{}{}
	}
	next.Revoked[grantID] = struct{}{}
	return next
}

// WithDeviceKeyRevocation records a device key revoked on the feed, with its revokedAtChainSeq. The
// key can no longer sign, and it can no longer sign chain links from that position on. Earlier
// versions are not changed.
func (s MachineState) WithDeviceKeyRevocation(keyID string, revokedAtChainSeq uint64) MachineState {
	next := s
	next.RevokedKeys = cloneRevoked(s.RevokedKeys)
	next.RevokedKeys[keyID] = revokedAtChainSeq
	return next
}

// AcceptPolicy checks one machine-policy envelope against the chain rules and, if it passes,
// returns the document and the next state:
//
//  1. Version must be exactly Version+1 (lower or equal is a rollback, a gap is rejected).
//  2. PrevHash must equal the head hash.
//  3. Every signature must verify and be by an active key that is a member of a chain pinned in
//     the previous signer set, proven by the envelope's chains (VerifySigners).
//  4. The document must validate, must carry the machine's own key ID, must not re-introduce a
//     revoked grant ID, and must not carry a grant that already expired beyond the clock tolerance.
//  5. The new signer set becomes the trusted set for the next version.
func (s MachineState) AcceptPolicy(env Envelope, v Verifier, now time.Time) (MachinePolicy, MachineState, error) {
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return MachinePolicy{}, MachineState{}, err
	}
	var doc MachinePolicy
	if err := decodeStrict(raw, &doc); err != nil {
		return MachinePolicy{}, MachineState{}, fail(CodeDocumentInvalid, "machine policy: %v", err)
	}
	if doc.Type != TypeMachinePolicy {
		return MachinePolicy{}, MachineState{}, fail(CodeDocumentTypeMismatch, "type %q", doc.Type)
	}
	if doc.MachineID != s.MachineID {
		return MachinePolicy{}, MachineState{}, fail(CodeDocumentMachineMismatch, "machineId %s", doc.MachineID)
	}
	if doc.Version <= s.Version {
		return MachinePolicy{}, MachineState{}, fail(CodePolicyRollback, "version %d is not after %d", doc.Version, s.Version)
	}
	if doc.Version != s.Version+1 {
		return MachinePolicy{}, MachineState{}, fail(CodePolicyVersionGap, "version %d after %d", doc.Version, s.Version)
	}
	if doc.PrevHash != s.HeadHash {
		return MachinePolicy{}, MachineState{}, fail(CodePolicyPrevHashMismatch, "prevHash does not match the chain head")
	}
	var extra []PinnedKey
	if s.MachineKey.Public != nil {
		extra = []PinnedKey{s.MachineKey}
	}
	payload, err := v.verifySigners(env, s.Signers, s.RevokedKeys, extra)
	if err != nil {
		return MachinePolicy{}, MachineState{}, err
	}
	if err := doc.Validate(); err != nil {
		return MachinePolicy{}, MachineState{}, err
	}
	if doc.MachineKeyID != s.MachineKeyID {
		return MachinePolicy{}, MachineState{}, fail(CodeMachineKeyMismatch, "machineKeyId is not the machine key")
	}
	if s.Version > 0 && doc.OwnerUserID != s.OwnerUserID {
		return MachinePolicy{}, MachineState{}, fail(CodeOwnerMismatch, "ownerUserId changed after genesis")
	}
	if doc.IssuedAt.After(now.Add(MaxClockSkew)) {
		return MachinePolicy{}, MachineState{}, fail(CodeIssuedInFuture, "issuedAt is ahead of the clock")
	}
	for _, g := range doc.Grants {
		if _, revoked := s.Revoked[g.ID]; revoked {
			return MachinePolicy{}, MachineState{}, fail(CodeGrantResurrected, "grant %s was revoked", g.ID)
		}
		if g.ExpiresAt != nil && g.ExpiresAt.Before(now.Add(-MaxClockSkew)) {
			return MachinePolicy{}, MachineState{}, fail(CodeGrantExpired, "grant %s expired", g.ID)
		}
	}
	next := MachineState{
		MachineID:    s.MachineID,
		MachineKeyID: s.MachineKeyID,
		OwnerUserID:  doc.OwnerUserID,
		Version:      doc.Version,
		HeadHash:     HashBase64URL(payload),
		Signers:      slices.Clone(doc.Signers),
		Revoked:      s.Revoked,
		RevokedKeys:  s.RevokedKeys,
		MachineKey:   s.MachineKey,
	}
	return doc, next, nil
}

// Validate checks the document's structure, independent of signatures.
func (p MachinePolicy) Validate() error {
	if p.MachineID == "" || !uuidPattern.MatchString(p.MachineID) {
		return fail(CodeDocumentInvalid, "machineId is not a UUID")
	}
	if p.Version < 1 {
		return fail(CodeDocumentInvalid, "version must be at least 1")
	}
	if p.IssuedAt.IsZero() {
		return fail(CodeDocumentInvalid, "issuedAt is required")
	}
	if !slices.Contains(validKinds, p.Kind) {
		return fail(CodeDocumentInvalid, "kind %q", p.Kind)
	}
	if p.Signers == nil || p.Services == nil || p.Grants == nil {
		return fail(CodeDocumentInvalid, "signers, services and grants must be arrays")
	}
	if err := validateSignerChains(p.Signers); err != nil {
		return err
	}
	if !keyIDPattern.MatchString(p.MachineKeyID) || !keyIDPattern.MatchString(p.NoiseKeyID) {
		return fail(CodeDocumentInvalid, "machineKeyId and noiseKeyId must be key IDs")
	}
	if !uuidPattern.MatchString(p.OwnerUserID) {
		return fail(CodeDocumentInvalid, "ownerUserId is not a UUID")
	}
	if p.AdminsAllowed.SSHAccounts == nil || p.SSH.AccountMap == nil || p.SSH.SharedServer.Groups == nil {
		return fail(CodeDocumentInvalid, "adminsAllowed.sshAccounts, ssh.accountMap and ssh.sharedServer.groups must be arrays")
	}
	for _, a := range p.AdminsAllowed.SSHAccounts {
		if !accountPattern.MatchString(a) {
			return fail(CodeDocumentInvalid, "adminsAllowed account %q", a)
		}
	}
	for _, m := range p.SSH.AccountMap {
		if err := validateGrantee(m.Grantee); err != nil {
			return err
		}
		if m.Accounts == nil {
			return fail(CodeDocumentInvalid, "accountMap accounts must be an array")
		}
		for _, a := range m.Accounts {
			if !accountPattern.MatchString(a) {
				return fail(CodeDocumentInvalid, "accountMap account %q", a)
			}
		}
	}
	names := map[string]bool{}
	for _, s := range p.Services {
		if !labelPattern.MatchString(s.Name) || names[s.Name] {
			return fail(CodeDocumentInvalid, "service name %q", s.Name)
		}
		names[s.Name] = true
		if !slices.Contains(validProtocols, s.Protocol) || s.Port < 1 || s.Port > 65535 {
			return fail(CodeDocumentInvalid, "service %q protocol or port", s.Name)
		}
	}
	ids := map[string]bool{}
	for _, g := range p.Grants {
		if !uuidPattern.MatchString(g.ID) || ids[g.ID] {
			return fail(CodeDocumentInvalid, "grant id %q", g.ID)
		}
		ids[g.ID] = true
		if err := validateGrantee(g.Grantee); err != nil {
			return err
		}
		if len(g.Permissions) == 0 {
			return fail(CodeDocumentInvalid, "grant %s has no permissions", g.ID)
		}
		for _, perm := range g.Permissions {
			if !slices.Contains(validPerms, perm) {
				return fail(CodeDocumentInvalid, "grant %s permission %q", g.ID, perm)
			}
		}
		if g.SSHAccounts == nil {
			return fail(CodeDocumentInvalid, "grant %s sshAccounts must be an array", g.ID)
		}
		for _, a := range g.SSHAccounts {
			if !accountPattern.MatchString(a) {
				return fail(CodeDocumentInvalid, "grant %s account %q", g.ID, a)
			}
		}
		// deviceKey is the signer-visible key ID, so the daemon can bind the grant offline.
		if g.DeviceKey != "" && !keyIDPattern.MatchString(g.DeviceKey) {
			return fail(CodeDocumentInvalid, "grant %s deviceKey", g.ID)
		}
	}
	return nil
}

func validateGrantee(g Grantee) error {
	if !slices.Contains(validGranteeTyp, g.Type) || !uuidPattern.MatchString(g.ID) {
		return fail(CodeDocumentInvalid, "grantee %q", g.Type)
	}
	switch g.Type {
	case "user":
		if !keyIDPattern.MatchString(g.ChainRootKeyID) {
			return fail(CodeDocumentInvalid, "user grantee needs a chainRootKeyId")
		}
	case "role":
		if g.ChainRootKeyID != "" {
			return fail(CodeDocumentInvalid, "role grantee must not carry a chainRootKeyId")
		}
	}
	return nil
}
