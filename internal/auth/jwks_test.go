package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
)

// TestJWKSRefetchIsRateLimited: an unknown kid causes at most one refetch per minute.
func TestJWKSRefetchIsRateLimited(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
			"x": policy.EncodeBase64URL(pad(key.X)), "y": policy.EncodeBase64URL(pad(key.Y)),
		}}})
	}))
	defer srv.Close()
	clock := time.Now()
	src := auth.NewJWKSSource(srv.URL, nil, func() time.Time { return clock })
	if _, err := src.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _ = src.Key(context.Background(), "unknown")
	}
	mu.Lock()
	if fetches != 1 {
		t.Fatalf("fetches %d within a minute, want 1", fetches)
	}
	mu.Unlock()
	clock = clock.Add(61 * time.Second)
	_, _ = src.Key(context.Background(), "unknown")
	mu.Lock()
	defer mu.Unlock()
	if fetches != 2 {
		t.Fatalf("fetches %d after a minute, want 2", fetches)
	}
}

func pad(v *big.Int) []byte {
	b := v.Bytes()
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// TestParseJWKSSkipsUnusableKeys keeps only EC P-256 signing keys.
func TestParseJWKSSkipsUnusableKeys(t *testing.T) {
	_, err := auth.ParseJWKS([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"x"}]}`))
	if err == nil {
		t.Fatalf("expected no usable keys")
	}
}

// TestJWKSFailsClosedAndShared (audit F9): while Portal is down, requests share one fetch and are spaced by backoff
// instead of each waiting on its own; stale keys keep working until JWKSMaxAge, then every token is refused.
func TestJWKSFailsClosedAndShared(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	fetches, down := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		fetches++
		isDown := down
		mu.Unlock()
		if isDown {
			time.Sleep(50 * time.Millisecond)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "k1", "x": policy.EncodeBase64URL(pad(key.X)), "y": policy.EncodeBase64URL(pad(key.Y)),
		}}})
	}))
	defer srv.Close()
	var cmu sync.Mutex
	clock := time.Now()
	now := func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	advance := func(d time.Duration) { cmu.Lock(); clock = clock.Add(d); cmu.Unlock() }
	src := auth.NewJWKSSource(srv.URL, nil, now)
	if _, err := src.Key(t.Context(), "k1"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	down, fetches = true, 0
	mu.Unlock()
	advance(auth.JWKSCacheTTL + time.Second)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := src.Key(t.Context(), "k1"); err != nil {
				t.Errorf("stale key refused before the maximum age: %v", err)
			}
		})
	}
	wg.Wait()
	mu.Lock()
	if fetches != 1 {
		t.Fatalf("%d fetches for 20 concurrent stale lookups, want 1", fetches)
	}
	mu.Unlock()
	advance(auth.JWKSMaxAge)
	if _, err := src.Key(t.Context(), "k1"); err == nil {
		t.Fatal("a key older than JWKSMaxAge was used")
	}
}
