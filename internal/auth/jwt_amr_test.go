package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
)

type oneKey struct{ key *ecdsa.PublicKey }

func (k oneKey) Key(context.Context, string) (*ecdsa.PublicKey, error) { return k.key, nil }

// signES256 signs claims the way Portal's signConnectToken does (jose SignJWT, alg ES256, kid, typ JWT).
func signES256(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + enc.EncodeToString(sig)
}

// TestPortalTokenWithAMR checks a token exactly in the shape Portal mints for Connect
// (apps/api/src/features/connect-bridge/token.ts connectClaims: iss, aud, sub, username, roles, admin, sid,
// auth_time, amr, iat, exp), and the bounds of amr.
func TestPortalTokenWithAMR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	v := auth.NewVerifier(auth.VerifierConfig{Issuer: "https://portal.example", Audience: "https://connect.example"},
		oneKey{&key.PublicKey}, func() time.Time { return now })
	portal := func(amr any) map[string]any {
		c := map[string]any{
			"iss": "https://portal.example", "aud": "https://connect.example",
			"sub": "6e0b9d2a-4c1f-4e8b-9a7d-3f5c2b1e0d99", "username": "alice", "roles": []string{"member"},
			"admin": false, "sid": "sess-1", "auth_time": now.Unix() - 60,
			"iat": now.Unix(), "exp": now.Unix() + 300,
		}
		if amr != nil {
			c["amr"] = amr
		}
		return c
	}

	claims, err := v.Verify(t.Context(), signES256(t, key, portal([]string{"passkey"})))
	if err != nil {
		t.Fatalf("Portal token rejected: %v", err)
	}
	if !slices.Equal(claims.AMR, []string{"passkey"}) || claims.AuthTime.Unix() != now.Unix()-60 {
		t.Fatalf("amr = %v, auth_time = %v", claims.AMR, claims.AuthTime)
	}
	// Tokens minted before amr still verify, with no factor.
	if claims, err := v.Verify(t.Context(), signES256(t, key, portal(nil))); err != nil || claims.AMR != nil {
		t.Fatalf("token without amr: %v %v", claims.AMR, err)
	}

	eight := []string{"passkey", "totp", "oauth_2fa", "oauth", "email", "recovery", "device", strings.Repeat("a", auth.MaxAMREntryLen)}
	if _, err := v.Verify(t.Context(), signES256(t, key, portal(eight))); err != nil {
		t.Fatalf("eight entries at the length limit: %v", err)
	}
	for name, amr := range map[string]any{
		"nine entries":   append(slices.Clone(eight), "x"),
		"entry too long": []string{strings.Repeat("a", auth.MaxAMREntryLen+1)},
		"empty entry":    []string{""},
		"not an array":   "passkey",
		"not strings":    []any{1},
	} {
		if _, err := v.Verify(t.Context(), signES256(t, key, portal(amr))); !errors.Is(err, auth.ErrInvalidToken) {
			t.Fatalf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

// TestStrongSession matches Portal's STRONG_FACTORS (apps/api/src/lib/security.ts), lower-cased as in the token.
func TestStrongSession(t *testing.T) {
	for _, m := range []string{"passkey", "totp", "oauth_2fa", "device"} {
		if !(auth.Claims{AMR: []string{m}}).StrongSession() {
			t.Fatalf("%s is strong", m)
		}
	}
	for _, amr := range [][]string{nil, {}, {"email"}, {"oauth"}, {"recovery"}, {"automation_key"}, {"PASSKEY"}} {
		if (auth.Claims{AMR: amr}).StrongSession() {
			t.Fatalf("%v is not strong", amr)
		}
	}
}
