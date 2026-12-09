// Package auth verifies Portal access tokens (ES256 JWTs, PROTOCOL.md section 5 and decision Q12).
// Verification is local: the signing keys come from Portal's JWKS (P7). Per-request state such as
// revoked sessions and user status is checked by the API layer against the directory mirror.
package auth

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// MaxTokenLifetime is the largest allowed exp − iat (Q12).
const MaxTokenLifetime = 300 * time.Second

// MaxClockSkew bounds how far ahead of the local clock an iat or nbf may be.
const MaxClockSkew = 5 * time.Minute

// ErrInvalidToken is returned for every rejected token. The reason is only logged as a code.
var ErrInvalidToken = errors.New("invalid access token")

// Claims are the verified claims of a Portal access token.
type Claims struct {
	Subject  string
	Username string
	Roles    []string
	Admin    bool
	SID      string
	IssuedAt time.Time
	Expires  time.Time
	// AuthTime is when the person last signed in to Portal (auth_time). Zero when the token has none.
	AuthTime time.Time
	// AMR names the factor behind AuthTime (amr, RFC 8176 style Portal names such as passkey, totp,
	// email or device). Nil when the token has none.
	AMR []string
}

// Bounds of the amr claim: a token outside them is rejected.
const (
	MaxAMREntries  = 8
	MaxAMREntryLen = 32
)

// KeySource returns the public key for a key ID.
type KeySource interface {
	Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error)
}

// VerifierConfig holds the expected issuer and audience.
type VerifierConfig struct {
	Issuer   string
	Audience string
}

// Verifier checks token structure, time bounds, audience, issuer and the ES256 signature.
type Verifier struct {
	cfg  VerifierConfig
	keys KeySource
	now  func() time.Time
}

// NewVerifier builds a verifier. now may be nil (time.Now is used).
func NewVerifier(cfg VerifierConfig, keys KeySource, now func() time.Time) *Verifier {
	if now == nil {
		now = time.Now
	}
	return &Verifier{cfg: cfg, keys: keys, now: now}
}

type rawHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type rawClaims struct {
	Sub      string          `json:"sub"`
	Username string          `json:"username"`
	Roles    []string        `json:"roles"`
	Admin    bool            `json:"admin"`
	SID      string          `json:"sid"`
	Iss      string          `json:"iss"`
	Aud      json.RawMessage `json:"aud"`
	Iat      *int64          `json:"iat"`
	Exp      *int64          `json:"exp"`
	Nbf      *int64          `json:"nbf"`
	AuthTime *int64          `json:"auth_time"`
	AMR      []string        `json:"amr"`
}

var b64 = base64.RawURLEncoding.Strict()

// Verify returns the claims of a valid token or ErrInvalidToken (wrapped with a short reason).
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, reject("malformed")
	}
	headerRaw, err := b64.DecodeString(parts[0])
	if err != nil {
		return Claims{}, reject("header_encoding")
	}
	var hdr rawHeader
	if err := strictJSON(headerRaw, &hdr); err != nil {
		return Claims{}, reject("header_json")
	}
	if hdr.Alg != "ES256" {
		return Claims{}, reject("alg_not_allowed")
	}
	if hdr.Kid == "" {
		return Claims{}, reject("kid_missing")
	}
	payloadRaw, err := b64.DecodeString(parts[1])
	if err != nil {
		return Claims{}, reject("payload_encoding")
	}
	var c rawClaims
	if err := strictJSON(payloadRaw, &c); err != nil {
		return Claims{}, reject("payload_json")
	}
	now := v.now()
	if c.Iss != v.cfg.Issuer {
		return Claims{}, reject("issuer")
	}
	if !audienceMatches(c.Aud, v.cfg.Audience) {
		return Claims{}, reject("audience")
	}
	if c.Iat == nil || c.Exp == nil {
		return Claims{}, reject("time_claims_missing")
	}
	iat := time.Unix(*c.Iat, 0)
	exp := time.Unix(*c.Exp, 0)
	if !exp.After(iat) || exp.Sub(iat) > MaxTokenLifetime {
		return Claims{}, reject("lifetime")
	}
	if !now.Before(exp) {
		return Claims{}, reject("expired")
	}
	if iat.After(now.Add(MaxClockSkew)) {
		return Claims{}, reject("iat_in_future")
	}
	if c.Nbf != nil {
		if *c.Nbf > *c.Iat {
			return Claims{}, reject("nbf_after_iat")
		}
		if now.Before(time.Unix(*c.Nbf, 0)) {
			return Claims{}, reject("nbf_in_future")
		}
	}
	if c.Sub == "" || c.SID == "" || len(c.SID) > 128 {
		return Claims{}, reject("subject_or_sid")
	}
	if !amrValid(c.AMR) {
		return Claims{}, reject("amr")
	}
	key, err := v.keys.Key(ctx, hdr.Kid)
	if err != nil {
		return Claims{}, reject("key_unknown")
	}
	if err := verifyES256(key, parts[0]+"."+parts[1], parts[2]); err != nil {
		return Claims{}, reject("signature")
	}
	return Claims{
		Subject: c.Sub, Username: c.Username, Roles: c.Roles, Admin: c.Admin, SID: c.SID,
		IssuedAt: iat, Expires: exp, AuthTime: authTimeOf(c.AuthTime), AMR: c.AMR,
	}, nil
}

func reject(code string) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, code)
}

func strictJSON(data []byte, out any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func audienceMatches(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

func verifyES256(key *ecdsa.PublicKey, signingInput, sigB64 string) error {
	sig, err := b64.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return errors.New("bad signature encoding")
	}
	digest := sha256.Sum256([]byte(signingInput))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return errors.New("signature mismatch")
	}
	return nil
}

// ParseJWK converts one EC P-256 JWK into a public key.
func ParseJWK(x, y string) (*ecdsa.PublicKey, error) {
	xb, err := b64.DecodeString(x)
	if err != nil || len(xb) != 32 {
		return nil, errors.New("jwk x")
	}
	yb, err := b64.DecodeString(y)
	if err != nil || len(yb) != 32 {
		return nil, errors.New("jwk y")
	}
	// ecdh validates the point is on the curve; ecdsa has no constructor from raw coordinates.
	point := append([]byte{0x04}, append(xb, yb...)...)
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil, errors.New("jwk point not on curve")
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)} //nolint:staticcheck // see the ecdh check above
	return key, nil
}

// strongFactors are the amr values of a strong Portal session (portal apps/api/src/lib/security.ts STRONG_FACTORS,
// lower-cased by the Connect token code): a Passkey, an authenticator app, GitHub/Discord with two-factor on, or an
// approval on another signed-in device. email, oauth, recovery and automation_key are not.
var strongFactors = map[string]bool{"passkey": true, "totp": true, "oauth_2fa": true, "device": true}

// StrongSession reports whether the token's amr names a strong factor. A token without amr is not strong.
func (c Claims) StrongSession() bool {
	for _, m := range c.AMR {
		if strongFactors[m] {
			return true
		}
	}
	return false
}

// amrValid bounds the amr claim: at most MaxAMREntries non-empty entries of at most MaxAMREntryLen bytes.
func amrValid(amr []string) bool {
	if len(amr) > MaxAMREntries {
		return false
	}
	for _, m := range amr {
		if m == "" || len(m) > MaxAMREntryLen {
			return false
		}
	}
	return true
}

// authTimeOf converts the optional auth_time claim. Absent or invalid means zero.
func authTimeOf(v *int64) time.Time {
	if v == nil || *v <= 0 {
		return time.Time{}
	}
	return time.Unix(*v, 0)
}
