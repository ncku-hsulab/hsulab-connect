package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
)

// Key and signature types.
const (
	KeyTypeEd25519  = "ed25519"
	KeyTypeWebAuthn = "webauthn"
)

// Envelope is the signed-document envelope (docs/PROTOCOL.md section 3).
//
// Payload is base64url(JCS(document)): the exact bytes every signature covers. The verifier
// requires those bytes to equal their own canonical form, so two implementations can never
// sign different bytes for the same logical document.
type Envelope struct {
	Payload    string      `json:"payload"`
	Signatures []Signature `json:"signatures"`
	// Chains prove, for chain-pinned signers, the device-link chains from the pinned root to the
	// signing keys (PROTOCOL.md section 4.1). Omitted when no signer is a chain member.
	Chains []ChainProof `json:"chains,omitempty"`
}

// Signature is one signature over the payload. Ed25519 uses Signature; WebAuthn uses
// AuthenticatorData, ClientDataJSON and Signature.
type Signature struct {
	Type              string `json:"type"`
	KeyID             string `json:"keyId"`
	Signature         string `json:"signature,omitempty"`
	AuthenticatorData string `json:"authenticatorData,omitempty"`
	ClientDataJSON    string `json:"clientDataJSON,omitempty"`
}

// Verifier holds the WebAuthn expectations of the deployment.
type Verifier struct {
	// RPID is the WebAuthn relying party ID, e.g. "portal.hsulab.net".
	RPID string
	// Origins are the allowed origins of the assertion's clientDataJSON.
	Origins []string
}

// PinnedKey is a signer or device key the verifier trusts. ID is "sha256:" followed by the
// hex SHA-256 of Public, so a key can never be substituted under the same ID.
type PinnedKey struct {
	ID     string
	Type   string
	Public []byte
}

// SignerRef is how a key appears inside a signed document (signers, device links).
type SignerRef struct {
	KeyID     string `json:"keyId"`
	Type      string `json:"type"`
	PublicKey string `json:"publicKey"`
	Label     string `json:"label,omitempty"`
}

var b64 = base64.RawURLEncoding.Strict()

// EncodeBase64URL encodes b without padding.
func EncodeBase64URL(b []byte) string { return b64.EncodeToString(b) }

// DecodeBase64URL decodes strict unpadded base64url.
func DecodeBase64URL(s string) ([]byte, error) {
	out, err := b64.DecodeString(s)
	if err != nil {
		return nil, fail(CodePayloadEncoding, "invalid base64url")
	}
	return out, nil
}

// HashBase64URL returns base64url(SHA-256(b)). It is the chain head hash and the WebAuthn challenge.
func HashBase64URL(b []byte) string {
	sum := sha256.Sum256(b)
	return EncodeBase64URL(sum[:])
}

// KeyIDFor returns the key ID for raw public key bytes.
func KeyIDFor(public []byte) string {
	sum := sha256.Sum256(public)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewEd25519Key pins a raw 32-byte Ed25519 public key.
func NewEd25519Key(public []byte) (PinnedKey, error) {
	if len(public) != ed25519.PublicKeySize {
		return PinnedKey{}, fail(CodeKeyInvalid, "ed25519 public key must be %d bytes", ed25519.PublicKeySize)
	}
	return PinnedKey{ID: KeyIDFor(public), Type: KeyTypeEd25519, Public: slices.Clone(public)}, nil
}

// NewWebAuthnKey pins a passkey COSE_Key (ES256 P-256 or EdDSA Ed25519).
func NewWebAuthnKey(cose []byte) (PinnedKey, error) {
	if _, err := parseCOSEKey(cose); err != nil {
		return PinnedKey{}, err
	}
	return PinnedKey{ID: KeyIDFor(cose), Type: KeyTypeWebAuthn, Public: slices.Clone(cose)}, nil
}

// Ref returns the document form of the key.
func (k PinnedKey) Ref(label string) SignerRef {
	return SignerRef{KeyID: k.ID, Type: k.Type, PublicKey: EncodeBase64URL(k.Public), Label: label}
}

// PinnedKeyFromRef parses a key carried in a signed document and checks its key ID.
func PinnedKeyFromRef(ref SignerRef) (PinnedKey, error) {
	public, err := DecodeBase64URL(ref.PublicKey)
	if err != nil {
		return PinnedKey{}, err
	}
	var key PinnedKey
	switch ref.Type {
	case KeyTypeEd25519:
		key, err = NewEd25519Key(public)
	case KeyTypeWebAuthn:
		key, err = NewWebAuthnKey(public)
	default:
		return PinnedKey{}, fail(CodeKeyInvalid, "unknown key type %q", ref.Type)
	}
	if err != nil {
		return PinnedKey{}, err
	}
	if key.ID != ref.KeyID {
		return PinnedKey{}, fail(CodeKeyInvalid, "keyId does not match publicKey")
	}
	return key, nil
}

// SignEd25519 signs an envelope payload with a pinned Ed25519 key's private half.
func SignEd25519(key PinnedKey, private ed25519.PrivateKey, payload []byte) (Signature, error) {
	if key.Type != KeyTypeEd25519 || !bytes.Equal(private.Public().(ed25519.PublicKey), key.Public) {
		return Signature{}, fail(CodeKeyInvalid, "private key does not match the pinned key")
	}
	sig := ed25519.Sign(private, payload)
	return Signature{Type: KeyTypeEd25519, KeyID: key.ID, Signature: EncodeBase64URL(sig)}, nil
}

// NewEnvelope wraps payload bytes (which must already be canonical) and signatures.
func NewEnvelope(payload []byte, signatures ...Signature) Envelope {
	return Envelope{Payload: EncodeBase64URL(payload), Signatures: signatures}
}

// Canonical returns the canonical JSON bytes of the envelope. This is the form stored and
// forwarded by Connect and the relay.
func (e Envelope) Canonical() ([]byte, error) { return jcs.Marshal(e) }

// DecodeEnvelope parses an envelope with unknown fields rejected.
func DecodeEnvelope(data []byte) (Envelope, error) {
	var env Envelope
	if err := decodeStrict(data, &env); err != nil {
		return Envelope{}, fail(CodeDocumentInvalid, "envelope: %v", err)
	}
	return env, nil
}

// decodePayloadBytes returns the payload bytes without trusting them.
func decodePayloadBytes(env Envelope) ([]byte, error) {
	if env.Payload == "" {
		return nil, fail(CodePayloadEncoding, "empty payload")
	}
	return DecodeBase64URL(env.Payload)
}

// decodeStrict decodes one JSON value into out, rejecting unknown fields and trailing data.
func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after document")
	}
	return nil
}

// VerifyEnvelope verifies every signature in env against signers and returns the payload bytes.
//
// All signatures must verify, every signing key must be in signers (the previous signer set
// when verifying a chain step), and no key may sign twice. The payload must already be
// canonical JCS.
func (v Verifier) VerifyEnvelope(env Envelope, signers []PinnedKey) ([]byte, error) {
	if len(env.Signatures) == 0 {
		return nil, fail(CodeNoSignature, "envelope has no signatures")
	}
	payload, err := decodePayloadBytes(env)
	if err != nil {
		return nil, err
	}
	if err := v.VerifyPayload(payload, env.Signatures, signers); err != nil {
		return nil, err
	}
	return payload, nil
}

// VerifyPayload is the payload-parameterised signature path: it checks signatures over payload bytes that
// the caller has already decoded. Envelopes use it through VerifyEnvelope; the enrollment approval bundle
// (PROTOCOL.md 12.1a, "Design: enrollment approval bundle") uses it with the bundle's own bytes. The payload
// must be canonical JCS, at least one signature must be present, and every signer must be in signers.
func (v Verifier) VerifyPayload(payload []byte, signatures []Signature, signers []PinnedKey) error {
	if len(signatures) == 0 {
		return fail(CodeNoSignature, "envelope has no signatures")
	}
	canonical, err := jcs.Canonicalize(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return fail(CodePayloadNotCanonical, "payload bytes are not canonical JCS")
	}
	seen := make(map[string]struct{}, len(signatures))
	for _, sig := range signatures {
		if _, dup := seen[sig.KeyID]; dup {
			return fail(CodeDuplicateSignature, "key %s signed twice", sig.KeyID)
		}
		seen[sig.KeyID] = struct{}{}
		key, ok := findKey(signers, sig.KeyID)
		if !ok {
			return fail(CodeSignerNotInPreviousSet, "signing key %s is not trusted for this step", sig.KeyID)
		}
		if err := v.verifySignature(key, sig, payload); err != nil {
			return err
		}
	}
	return nil
}

func (v Verifier) verifySignature(key PinnedKey, sig Signature, payload []byte) error {
	switch {
	case key.Type == KeyTypeEd25519 && sig.Type == KeyTypeEd25519:
		raw, err := DecodeBase64URL(sig.Signature)
		if err != nil {
			return err
		}
		if !ed25519.Verify(key.Public, payload, raw) {
			return fail(CodeSignatureInvalid, "ed25519 signature by %s does not verify", key.ID)
		}
		return nil
	case key.Type == KeyTypeWebAuthn && sig.Type == KeyTypeWebAuthn:
		return v.verifyWebAuthn(key, sig, payload)
	default:
		return fail(CodeSignatureTypeMismatch, "signature type %q does not match key type %q", sig.Type, key.Type)
	}
}

func findKey(keys []PinnedKey, id string) (PinnedKey, bool) {
	for _, k := range keys {
		if k.ID == id {
			return k, true
		}
	}
	return PinnedKey{}, false
}
