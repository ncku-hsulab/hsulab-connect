package auth

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// JWKSRefetchInterval bounds refetches for unknown key IDs (P7: at most once a minute).
const JWKSRefetchInterval = time.Minute

// JWKSCacheTTL is how long a fetched key set is trusted without a refetch (P7: cacheable 1 h).
const JWKSCacheTTL = time.Hour

// JWKSSource fetches Portal's token key set and caches it.
type JWKSSource struct {
	URL    string
	Client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]*ecdsa.PublicKey
	fetchedAt time.Time
	attemptAt time.Time
}

// NewJWKSSource creates a JWKS source. client may be nil.
func NewJWKSSource(url string, client *http.Client, now func() time.Time) *JWKSSource {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return &JWKSSource{URL: url, Client: client, now: now}
}

// Key returns the key with the given kid. A missing kid triggers a refetch at most once a minute.
func (s *JWKSSource) Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	stale := s.keys == nil || now.Sub(s.fetchedAt) >= JWKSCacheTTL
	if k, ok := s.keys[kid]; ok && !stale {
		return k, nil
	}
	if stale || now.Sub(s.attemptAt) >= JWKSRefetchInterval {
		if err := s.fetchLocked(ctx, now); err != nil && s.keys == nil {
			return nil, err
		}
	}
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown kid")
}

func (s *JWKSSource) fetchLocked(ctx context.Context, now time.Time) error {
	s.attemptAt = now
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return err
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	keys, err := ParseJWKS(body)
	if err != nil {
		return err
	}
	s.keys = keys
	s.fetchedAt = now
	return nil
}

// ParseJWKS parses a JWK set and keeps only usable EC P-256 signing keys.
func ParseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("jwks json: %w", err)
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || k.Kid == "" || (k.Alg != "" && k.Alg != "ES256") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := ParseJWK(k.X, k.Y)
		if err != nil {
			continue
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("jwks has no usable keys")
	}
	return out, nil
}

// StaticKeys serves a fixed key set (tests and local development).
type StaticKeys map[string]*ecdsa.PublicKey

// Key implements KeySource.
func (s StaticKeys) Key(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
	if k, ok := s[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown kid")
}
