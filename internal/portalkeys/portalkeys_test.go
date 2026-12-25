package portalkeys

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func testKey(b byte) (ed25519.PublicKey, map[string]string) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = b
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return pub, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": policy.EncodeBase64URL(pub), "kid": policy.KeyIDFor(pub)}
}

// A STREAM key is never a member key. An unknown ID asks Portal again, but not on every lookup, and an outage forgets
// nothing.
func TestMembers(t *testing.T) {
	stream, streamJWK := testKey(1)
	member, memberJWK := testKey(2)
	next, nextJWK := testKey(3)
	forged := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": memberJWK["x"], "kid": policy.KeyIDFor([]byte("other"))}
	listed, status, calls := []map[string]string{memberJWK, forged}, http.StatusOK, 0
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != Path {
			t.Error("wrong path", r.URL.Path)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{streamJWK}, "memberKeys": listed})
	}))
	defer portal.Close()
	now := time.Now()
	m := NewMembers(portal.URL, func() time.Time { return now })
	check := func(what string, key ed25519.PublicKey, want bool, wantCalls int) {
		t.Helper()
		got, ok := m.Key(policy.KeyIDFor(key))
		if ok != want || ok && !got.Equal(key) || calls != wantCalls {
			t.Fatalf("%s: found %v, want %v; %d requests, want %d", what, ok, want, calls, wantCalls)
		}
	}
	check("member key", member, true, 1)
	check("known key", member, true, 1)
	check("STREAM key", stream, false, 1)
	if _, ok := m.Key(forged["kid"]); ok {
		t.Fatal("accepted a key under another ID")
	}
	listed = append(listed, nextJWK)
	check("new key, asked too soon", next, false, 1)
	now = now.Add(memberRetry)
	check("new key", next, true, 2)
	now, status = now.Add(memberRetry), http.StatusBadGateway
	check("unknown key in an outage", stream, false, 3)
	check("known key in an outage", member, true, 3)
}
