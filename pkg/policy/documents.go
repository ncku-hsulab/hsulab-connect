package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Document types for single-signer documents.
const (
	TypeLabJoin     = "hsulab.join-token/1"
	TypeGrantNotice = "hsulab.grant-notice/1"
	TypeHostKeys    = "hsulab.host-keys/1"
)

// MaxJoinTokenLifetime bounds how long a lab join token may stay valid.
const MaxJoinTokenLifetime = 7 * 24 * time.Hour

// JoinToken authorizes enrolling up to MaxUses lab machines. The CLI generates the secret locally
// and signs only its SHA-256 (TokenHash) with its device key, so neither Connect nor Portal can
// mint one (design doc section 3, bulk lab enrollment).
type JoinToken struct {
	Type      string    `json:"type"`
	TokenID   string    `json:"tokenId"`
	IssuedBy  string    `json:"issuedBy"`
	Kind      string    `json:"kind"`
	MaxUses   int       `json:"maxUses"`
	IssuedAt  Timestamp `json:"issuedAt"`
	ExpiresAt Timestamp `json:"expiresAt"`
	TokenHash string    `json:"tokenHash"`
	// Signers are the administrator chains that a LAB enrollment redeeming this token pins as its
	// genesis signer set, exactly (PROTOCOL.md 12.1, "Lab genesis").
	Signers []SignerChain `json:"signers"`
}

// AcceptJoinToken verifies a join token signed by the issuer's CLI device key (Ed25519).
func AcceptJoinToken(env Envelope, signer PinnedKey, v Verifier, now time.Time) (JoinToken, error) {
	if signer.Type != KeyTypeEd25519 {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "join tokens are signed by a CLI device key")
	}
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return JoinToken{}, err
	}
	var tok JoinToken
	if err := decodeStrict(raw, &tok); err != nil {
		return JoinToken{}, fail(CodeDocumentInvalid, "join token: %v", err)
	}
	if tok.Type != TypeLabJoin {
		return JoinToken{}, fail(CodeDocumentTypeMismatch, "type %q", tok.Type)
	}
	if !uuidPattern.MatchString(tok.TokenID) || !uuidPattern.MatchString(tok.IssuedBy) {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "tokenId or issuedBy is not a UUID")
	}
	if tok.Kind != "LAB" || tok.MaxUses < 1 || tok.MaxUses > 1000 {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "kind or maxUses out of range")
	}
	if !isLowerHex64(tok.TokenHash) {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "tokenHash must be 64 hex characters")
	}
	if tok.Signers == nil {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "signers must be an array")
	}
	if err := validateSignerChains(tok.Signers); err != nil {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "signers: %v", err)
	}
	if tok.IssuedAt.IsZero() || tok.ExpiresAt.Before(now.Add(-MaxClockSkew)) {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "token already expired")
	}
	if tok.ExpiresAt.Sub(tok.IssuedAt.Time) > MaxJoinTokenLifetime {
		return JoinToken{}, fail(CodeJoinTokenInvalid, "token lifetime exceeds %s", MaxJoinTokenLifetime)
	}
	if _, err := v.VerifyEnvelope(env, []PinnedKey{signer}); err != nil {
		return JoinToken{}, err
	}
	return tok, nil
}

// TokenHashOf returns the lowercase hex SHA-256 used as TokenHash for a secret.
func TokenHashOf(secret []byte) string {
	sum := sha256.Sum256(secret)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// GrantNotice tells the owner's other machines about a new grant. It is signed with the target
// machine key and relayed end to end, so Portal can drop a notice but cannot forge one.
type GrantNotice struct {
	Type          string     `json:"type"`
	MachineID     string     `json:"machineId"`
	GrantID       string     `json:"grantId"`
	PolicyVersion uint64     `json:"policyVersion"`
	Grantee       Grantee    `json:"grantee"`
	Permissions   []string   `json:"permissions"`
	IssuedAt      Timestamp  `json:"issuedAt"`
	ExpiresAt     *Timestamp `json:"expiresAt,omitempty"`
}

// AcceptGrantNotice verifies a grant notice signed by the machine's Ed25519 key.
func AcceptGrantNotice(env Envelope, machineKey PinnedKey, v Verifier) (GrantNotice, error) {
	if machineKey.Type != KeyTypeEd25519 {
		return GrantNotice{}, fail(CodeKeyInvalid, "machine keys are Ed25519")
	}
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return GrantNotice{}, err
	}
	var n GrantNotice
	if err := decodeStrict(raw, &n); err != nil {
		return GrantNotice{}, fail(CodeDocumentInvalid, "grant notice: %v", err)
	}
	if n.Type != TypeGrantNotice {
		return GrantNotice{}, fail(CodeDocumentTypeMismatch, "type %q", n.Type)
	}
	if !uuidPattern.MatchString(n.MachineID) || !uuidPattern.MatchString(n.GrantID) {
		return GrantNotice{}, fail(CodeDocumentInvalid, "machineId or grantId is not a UUID")
	}
	if err := validateGrantee(n.Grantee); err != nil {
		return GrantNotice{}, err
	}
	if _, err := v.VerifyEnvelope(env, []PinnedKey{machineKey}); err != nil {
		return GrantNotice{}, err
	}
	return n, nil
}

// HostKeys is the list of SSH host keys hsulabd reports, signed by the machine key so clients can
// pin them in known_hosts without trust-on-first-use.
type HostKeys struct {
	Type      string         `json:"type"`
	MachineID string         `json:"machineId"`
	IssuedAt  Timestamp      `json:"issuedAt"`
	HostKeys  []HostKeyEntry `json:"hostKeys"`
}

// HostKeyEntry is one OpenSSH host public key.
type HostKeyEntry struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
}

// AcceptHostKeys verifies a host-keys document signed by the machine key.
func AcceptHostKeys(env Envelope, machineKey PinnedKey, v Verifier) (HostKeys, error) {
	if machineKey.Type != KeyTypeEd25519 {
		return HostKeys{}, fail(CodeKeyInvalid, "machine keys are Ed25519")
	}
	raw, err := decodePayloadBytes(env)
	if err != nil {
		return HostKeys{}, err
	}
	var hk HostKeys
	if err := decodeStrict(raw, &hk); err != nil {
		return HostKeys{}, fail(CodeDocumentInvalid, "host keys: %v", err)
	}
	if hk.Type != TypeHostKeys {
		return HostKeys{}, fail(CodeDocumentTypeMismatch, "type %q", hk.Type)
	}
	if !uuidPattern.MatchString(hk.MachineID) || hk.HostKeys == nil {
		return HostKeys{}, fail(CodeDocumentInvalid, "machineId or hostKeys invalid")
	}
	if _, err := v.VerifyEnvelope(env, []PinnedKey{machineKey}); err != nil {
		return HostKeys{}, err
	}
	return hk, nil
}
