// Package portalkeys reads the Ed25519 keys that Portal publishes at GET /api/v1/connect-bridge/stream-keys. STREAM keys
// sign directories and proofs. Member keys sign one thing: the link that adds a member's Passkey to the member's chain
// (PROTOCOL.md 12.36). The two sets are never mixed.
package portalkeys

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Path is Portal's key set. It is public.
const Path = "/api/v1/connect-bridge/stream-keys"

const maxBody = 64 << 10

// Set is one answer of Portal. Raw is its exact body, which daemons read too.
type Set struct {
	Stream map[string]ed25519.PublicKey
	Member map[string]ed25519.PublicKey
	Raw    []byte
}

// jwk is an RFC 7517 key: kid is "sha256:<hex of SHA-256(raw key)>", x is the raw 32-byte key.
type jwk struct {
	KTY string `json:"kty"`
	CRV string `json:"crv"`
	X   string `json:"x"`
	KID string `json:"kid"`
}

// Fetch reads the key set from the Portal origin base (no trailing slash).
func Fetch(ctx context.Context, client *http.Client, base string) (Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+Path, nil)
	if err != nil {
		return Set{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Set{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Set{}, fmt.Errorf("stream keys status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Set{}, err
	}
	if len(raw) > maxBody {
		return Set{}, errors.New("stream keys response too large")
	}
	var body struct {
		Keys       []jwk `json:"keys"`
		MemberKeys []jwk `json:"memberKeys"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return Set{}, err
	}
	return Set{Stream: usable(body.Keys), Member: usable(body.MemberKeys), Raw: raw}, nil
}

// usable keeps the Ed25519 keys whose ID matches the key.
func usable(keys []jwk) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		if k.KTY != "OKP" || k.CRV != "Ed25519" {
			continue
		}
		pub, err := policy.DecodeBase64URL(k.X)
		if err != nil || len(pub) != ed25519.PublicKeySize || policy.KeyIDFor(pub) != k.KID {
			continue
		}
		out[k.KID] = pub
	}
	return out
}

// memberRetry spaces the requests that unknown key IDs cause. fetchTimeout bounds one of them.
const (
	memberRetry  = 10 * time.Second
	fetchTimeout = 5 * time.Second
)

// Members answers policy.Verifier.MemberKey. Portal lists a member key for good, so a known key is never asked for again.
type Members struct {
	base   string
	client *http.Client
	now    func() time.Time

	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey

	// fetching guards lastFetch and lets one request run at a time. Lookups of known keys never wait for it.
	fetching  sync.Mutex
	lastFetch time.Time
}

// NewMembers reads the member keys of the Portal origin base (no trailing slash). now may be nil.
func NewMembers(base string, now func() time.Time) *Members {
	if now == nil {
		now = time.Now
	}
	client := &http.Client{
		Timeout: fetchTimeout,
		// Only Portal itself names its keys.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Members{base: base, client: client, now: now}
}

// Key returns the member key with this ID. An unknown ID reads the set again, at most once per memberRetry.
func (m *Members) Key(id string) (ed25519.PublicKey, bool) {
	if key, ok := m.known(id); ok {
		return key, true
	}
	m.refresh()
	return m.known(id)
}

func (m *Members) known(id string) (ed25519.PublicKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key, ok := m.keys[id]
	return key, ok
}

// refresh keeps the known keys when Portal does not answer.
func (m *Members) refresh() {
	m.fetching.Lock()
	defer m.fetching.Unlock()
	if !m.lastFetch.IsZero() && m.now().Sub(m.lastFetch) < memberRetry {
		return
	}
	set, err := Fetch(context.Background(), m.client, m.base)
	m.lastFetch = m.now()
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys = set.Member
}
