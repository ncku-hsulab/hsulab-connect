package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// WebAuthn flag bits in authenticatorData (W3C WebAuthn section 6.1).
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	// authDataMinLen is rpIdHash (32) + flags (1) + signCount (4).
	authDataMinLen  = 37
	webAuthnGetType = "webauthn.get"
)

// coseKey is the subset of COSE_Key (RFC 9053) used by passkeys: EC2/P-256/ES256 and OKP/Ed25519/EdDSA.
type coseKey struct {
	Kty int64  `cbor:"1,keyasint,omitempty"`
	Alg int64  `cbor:"3,keyasint,omitempty"`
	Crv int64  `cbor:"-1,keyasint,omitempty"`
	X   []byte `cbor:"-2,keyasint,omitempty"`
	Y   []byte `cbor:"-3,keyasint,omitempty"`
}

const (
	coseKtyOKP     = 1
	coseKtyEC2     = 2
	coseAlgES256   = -7
	coseAlgEdDSA   = -8
	coseCrvP256    = 1
	coseCrvEd25519 = 6
)

var coseDecMode cbor.DecMode

func init() {
	mode, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("policy: cbor decode mode: %v", err))
	}
	coseDecMode = mode
}

// parseCOSEKey validates a passkey public key in COSE form.
func parseCOSEKey(data []byte) (coseKey, error) {
	var k coseKey
	if err := coseDecMode.Unmarshal(data, &k); err != nil {
		return coseKey{}, fail(CodeKeyInvalid, "COSE_Key: %v", err)
	}
	switch {
	case k.Kty == coseKtyEC2 && k.Alg == coseAlgES256 && k.Crv == coseCrvP256 && len(k.X) == 32 && len(k.Y) == 32:
		return k, nil
	case k.Kty == coseKtyOKP && k.Alg == coseAlgEdDSA && k.Crv == coseCrvEd25519 && len(k.X) == ed25519.PublicKeySize:
		return k, nil
	default:
		return coseKey{}, fail(CodeKeyInvalid, "unsupported COSE_Key (kty=%d alg=%d crv=%d)", k.Kty, k.Alg, k.Crv)
	}
}

// verifyMessage checks a signature over message with the COSE key. ES256 hashes message with
// SHA-256 and expects DER (WebAuthn format); EdDSA signs message directly.
func (k coseKey) verifyMessage(message, sig []byte) bool {
	switch k.Alg {
	case coseAlgES256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, append(slices.Clone(k.X), k.Y...)...))
		if err != nil {
			return false
		}
		digest := sha256.Sum256(message)
		return ecdsa.VerifyASN1(pub, digest[:], sig)
	case coseAlgEdDSA:
		return ed25519.Verify(k.X, message, sig)
	default:
		return false
	}
}

// verifyWebAuthn checks a WebAuthn assertion whose challenge is base64url(SHA-256(payload)).
//
// Checks (W3C WebAuthn section 7.2 and the design doc section 8.2): rpIdHash, UP and UV flags,
// clientData type, challenge, origin and crossOrigin, then the signature over
// authenticatorData || SHA-256(clientDataJSON). The signature counter is not checked because
// synced passkeys report 0.
func (v Verifier) verifyWebAuthn(key PinnedKey, sig Signature, payload []byte) error {
	if v.RPID == "" {
		return fail(CodeKeyInvalid, "verifier has no RP ID")
	}
	authData, err := DecodeBase64URL(sig.AuthenticatorData)
	if err != nil {
		return err
	}
	clientData, err := DecodeBase64URL(sig.ClientDataJSON)
	if err != nil {
		return err
	}
	raw, err := DecodeBase64URL(sig.Signature)
	if err != nil {
		return err
	}
	if len(authData) < authDataMinLen {
		return fail(CodeWebAuthnAuthDataInvalid, "authenticatorData is %d bytes", len(authData))
	}
	rpHash := sha256.Sum256([]byte(v.RPID))
	if !bytes.Equal(authData[:32], rpHash[:]) {
		return fail(CodeWebAuthnRPIDMismatch, "rpIdHash does not match the relying party")
	}
	flags := authData[32]
	if flags&flagUserPresent == 0 {
		return fail(CodeWebAuthnUserPresenceMissing, "user presence flag not set")
	}
	if flags&flagUserVerified == 0 {
		return fail(CodeWebAuthnUVMissing, "user verification flag not set; signing requires UV")
	}
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(clientData, &cd); err != nil {
		return fail(CodeWebAuthnClientDataInvalid, "clientDataJSON: %v", err)
	}
	if cd.Type != webAuthnGetType {
		return fail(CodeWebAuthnTypeMismatch, "clientData type %q", cd.Type)
	}
	if cd.Challenge != HashBase64URL(payload) {
		return fail(CodeWebAuthnChallengeMismatch, "challenge is not base64url(SHA-256(payload))")
	}
	if !slices.Contains(v.Origins, cd.Origin) {
		return fail(CodeWebAuthnOriginMismatch, "origin %q is not allowed", cd.Origin)
	}
	if cd.CrossOrigin {
		return fail(CodeWebAuthnCrossOrigin, "cross-origin assertions are not accepted")
	}
	cdHash := sha256.Sum256(clientData)
	message := append(slices.Clone(authData), cdHash[:]...)
	cose, err := parseCOSEKey(key.Public)
	if err != nil {
		return err
	}
	if !cose.verifyMessage(message, raw) {
		return fail(CodeWebAuthnSignatureInvalid, "passkey signature by %s does not verify", key.ID)
	}
	return nil
}
