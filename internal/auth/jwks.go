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

// JWKSRefetchInterval bounds refetches for unknown key IDs (P7: at most once a minute), and is the longest wait
// between attempts while Portal fails.
const JWKSRefetchInterval = time.Minute

// JWKSCacheTTL is how long a fetched key set is trusted without a refetch (P7: cacheable 1 h).
const JWKSCacheTTL = time.Hour

// JWKSMaxAge is how long a key set is used at all while refetches fail. After it every token is refused, so a key that
// Portal removed stops working within this bound even when Portal cannot be reached (audit F9).
const JWKSMaxAge = 24 * time.Hour

// jwksFirstRetry is the wait after the first failed attempt; each further failure doubles it up to
// JWKSRefetchInterval.
const jwksFirstRetry = time.Second

// JWKSSource fetches Portal's token key set and caches it. The fetch runs outside the lock and is shared by all
// callers that need it at once, so a slow Portal never queues every request behind it (audit F9).
type JWKSSource struct {
	URL    string
	Client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]*ecdsa.PublicKey
	fetchedAt time.Time
	// nextAttempt is the earliest time of the next fetch; failures is the number of failed attempts in a row.
	nextAttempt time.Time
	failures    int
	inflight    chan struct{}
	lastErr     error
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

// Key returns the key with the given kid. A stale set or a missing kid triggers a refetch, at most one at a time and
// spaced by the backoff. A set older than JWKSMaxAge is not used.
func (s *JWKSSource) Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	for {
		s.mu.Lock()
		now := s.now()
		usable := s.keys != nil && now.Sub(s.fetchedAt) < JWKSMaxAge
		stale := !usable || now.Sub(s.fetchedAt) >= JWKSCacheTTL
		k, known := s.keys[kid]
		if known && usable && !stale {
			s.mu.Unlock()
			return k, nil
		}
		if wait := s.inflight; wait != nil {
			s.mu.Unlock()
			select {
			case <-wait:
				s.mu.Lock()
				k, known = s.keys[kid]
				usable = s.keys != nil && s.now().Sub(s.fetchedAt) < JWKSMaxAge
				err := s.lastErr
				s.mu.Unlock()
				return s.answer(k, known, usable, err)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if now.Before(s.nextAttempt) {
			err := s.lastErr
			s.mu.Unlock()
			return s.answer(k, known, usable, err)
		}
		done := make(chan struct{})
		s.inflight = done
		s.mu.Unlock()

		keys, err := s.fetch(ctx)

		s.mu.Lock()
		now = s.now()
		s.inflight = nil
		s.lastErr = err
		if err == nil {
			s.keys, s.fetchedAt, s.failures = keys, now, 0
			s.nextAttempt = now.Add(JWKSRefetchInterval)
		} else {
			s.failures++
			s.nextAttempt = now.Add(min(jwksFirstRetry<<min(s.failures-1, 10), JWKSRefetchInterval))
		}
		s.mu.Unlock()
		close(done)
	}
}

// answer is the result of a lookup that does not fetch.
func (s *JWKSSource) answer(k *ecdsa.PublicKey, known, usable bool, fetchErr error) (*ecdsa.PublicKey, error) {
	switch {
	case known && usable:
		return k, nil
	case !usable && fetchErr != nil:
		return nil, fetchErr
	case !usable:
		return nil, errors.New("jwks unavailable")
	default:
		return nil, errors.New("unknown kid")
	}
}

// fetch reads and parses the key set.
func (s *JWKSSource) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return ParseJWKS(body)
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
