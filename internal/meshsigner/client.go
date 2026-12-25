package meshsigner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

const Path = "/api/v1/connect-bridge/mesh-signer"

var errUnavailable = errors.New("mesh signer proof unavailable")

// Proof preserves the exact signed bytes. The daemon must verify the signature
// with its trusted Portal STREAM keys and check the current root and revocations.
type Proof struct {
	Kid       string `json:"kid"`
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

type entry struct {
	done  chan struct{}
	until time.Time
	proof Proof
}

type cacheKey struct {
	ref     versionRef
	path    string
	subject subject
	head    string // the last link sent, which fixes every link before it
	kind    string
}

type proofRequest interface {
	key() cacheKey
	accept(Proof, time.Time) bool
}

func (r request) key() cacheKey {
	key := cacheKey{path: Path, subject: r.subject}
	if n := len(r.Links); n > 0 {
		key.head = policy.HashBase64URL([]byte(r.Links[n-1].Payload))
	}
	return key
}

func (r request) accept(p Proof, now time.Time) bool { return p.matches(r.subject, now) }

type Client struct {
	bridge *notifybridge.Bridge
	now    func() time.Time
	mu     sync.Mutex
	cache  map[cacheKey]*entry
	retry  map[string]time.Time
}

func New(bridge *notifybridge.Bridge) *Client {
	// A redirect must never send the private chain to a different endpoint.
	if bridge != nil && bridge.HTTP != nil {
		b, h := *bridge, *bridge.HTTP
		h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		b.HTTP = &h
		bridge = &b
	}
	return &Client{bridge: bridge, now: time.Now, cache: make(map[cacheKey]*entry), retry: make(map[string]time.Time)}
}

// Proof requires the policy envelope and pin already verified by the caller.
// A shared in-flight entry coalesces concurrent refreshes. Cache only the
// public response, never the private chain or a raw Portal error.
//
// chain is the owner's full current chain when one of its keys is revoked, else nil. It is then sent whole, because the
// proof in env may end before the revocation (PROTOCOL.md 12.34). A chain over the protocol limit cannot be sent.
func (c *Client) Proof(ctx context.Context, signer policy.SignerChain, env policy.Envelope, chain []policy.Envelope) (Proof, error) {
	full := len(chain) > 0 && len(chain) <= policy.MaxChainLinks
	if full {
		env.Chains = []policy.ChainProof{{Links: chain}}
	}
	r, ok := selectSigner(signer, env)
	if !ok {
		return Proof{}, errUnavailable
	}
	if full {
		r.Links = flatLinks(chain)
	}
	return c.cached(ctx, r)
}

func (c *Client) cached(ctx context.Context, r proofRequest) (Proof, error) {
	if c == nil || c.bridge == nil || c.bridge.HTTP == nil || c.bridge.Token == "" {
		return Proof{}, errUnavailable
	}
	if err := ctx.Err(); err != nil {
		return Proof{}, err
	}
	key := r.key()
	c.mu.Lock()
	now := c.now()
	if e := c.cache[key]; e != nil && (e.until.IsZero() || now.Before(e.until)) {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return Proof{}, ctx.Err()
		case <-e.done:
			if e.proof.Kid == "" || !c.now().Before(e.until) {
				return Proof{}, errUnavailable
			}
			return e.proof, nil
		}
	}
	if now.Before(c.retry[key.path]) {
		c.mu.Unlock()
		return Proof{}, errUnavailable
	}
	if len(c.cache) >= 1024 {
		maps.DeleteFunc(c.cache, func(_ cacheKey, e *entry) bool { return !e.until.IsZero() && !now.Before(e.until) })
		if len(c.cache) >= 1024 {
			c.mu.Unlock()
			return Proof{}, errUnavailable
		}
	}
	e := &entry{done: make(chan struct{})}
	c.cache[key] = e
	c.mu.Unlock()

	p, ttl := c.fetch(ctx, r)
	c.mu.Lock()
	e.proof, e.until = p, c.now().Add(ttl)
	close(e.done)
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Proof{}, err
	}
	if p.Kid == "" {
		return Proof{}, errUnavailable
	}
	return p, nil
}

func (c *Client) fetch(ctx context.Context, r proofRequest) (Proof, time.Duration) {
	raw, err := json.Marshal(r)
	if err != nil {
		return Proof{}, 10 * time.Second
	}
	key := r.key()
	resp, err := c.bridge.Post(ctx, key.path, raw)
	// Portal may have committed the decision before the response was lost.
	// Replay only the identical signed bytes, within the original deadline.
	// Never retry a denial, conflict or rate limit, or create a new draft.
	var write bool
	switch a := r.(type) {
	case approvalRequest:
		write = a.Approval != nil
	case groupRequest:
		write = a.Approval != nil
	}
	if write && ctx.Err() == nil &&
		(err != nil || (resp.Status == http.StatusOK && !json.Valid(resp.Body))) {
		resp, err = c.bridge.Post(ctx, key.path, raw)
	}
	// Rate limits and outages apply to a bridge endpoint. Do not probe it
	// again for every other signer while the same view is being assembled.
	// A 503 from mesh-edge can mean just that one identity is unconfigured.
	if ctx.Err() == nil && (err != nil || resp.Status == http.StatusTooManyRequests || (key.path != EdgePath && resp.Status >= 500)) {
		until := c.now().Add(max(10*time.Second, resp.RetryAfter))
		c.mu.Lock()
		if until.After(c.retry[key.path]) {
			c.retry[key.path] = until
		}
		c.mu.Unlock()
	}
	var p Proof
	if err != nil || resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &p) != nil || !r.accept(p, c.now()) {
		return Proof{}, max(10*time.Second, resp.RetryAfter)
	}
	return p, 5 * time.Minute
}

type validity struct {
	Type      string           `json:"type"`
	IssuedAt  policy.Timestamp `json:"issuedAt"`
	ExpiresAt policy.Timestamp `json:"expiresAt"`
}

func (p Proof) matches(want subject, now time.Time) bool {
	var b struct {
		subject
		validity
	}
	return json.Unmarshal([]byte(p.Body), &b) == nil && b.Type == "hsulab.mesh-signer/1" && b.subject == want && p.valid(b, b.validity, now)
}

func (p Proof) valid(body any, b validity, now time.Time) bool {
	if p.Kid == "" || b.ExpiresAt.Sub(b.IssuedAt.Time) != 10*time.Minute || b.IssuedAt.After(now) || !now.Add(5*time.Minute).Before(b.ExpiresAt.Time) {
		return false
	}
	raw, err := jcs.Marshal(body)
	if err != nil || string(raw) != p.Body {
		return false
	}
	sig, err := policy.DecodeBase64URL(p.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && policy.EncodeBase64URL(sig) == p.Signature
}
