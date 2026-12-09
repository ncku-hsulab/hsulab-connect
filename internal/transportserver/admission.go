package transportserver

import (
	"container/list"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Admission limits of the relay. A change to one is a design change (PROTOCOL.md section 8, 12.21).
const (
	// HandshakesPerSecondPerIP is the admission limit for new connections from one source (an IPv4 address or an
	// IPv6 /64).
	HandshakesPerSecondPerIP = 10
	// FailedMTLSPenalty is the longest block of a source after failed mTLS handshakes. The first failure blocks for
	// FirstFailurePenalty, and each further failure doubles it up to this bound (audit F7).
	FailedMTLSPenalty = 60 * time.Second
	// FirstFailurePenalty is the block after one failed handshake.
	FirstFailurePenalty = time.Second
	// failureMemory is how long a source's failure count is kept after its last failure.
	failureMemory = 10 * time.Minute
)

// Admission errors. Both mean the new connection is refused before its handshake completes.
var (
	ErrRateLimited = errors.New("transport: too many handshakes from this source address")
	ErrPenalized   = errors.New("transport: source address is blocked after a failed mTLS handshake")
)

// maxTrackedSources bounds the per-source state. The least recently used entry is evicted in O(1) when it is
// exceeded (audit F2).
const maxTrackedSources = 65536

// Admission is the relay's handshake guard. It is a per-source token bucket (HandshakesPerSecondPerIP) plus a
// penalty with backoff after failed mTLS handshakes, and a penalty per (source, key) for a key the relay does not
// know, so one unknown key does not block everyone behind the same NAT. A source is an IPv4 address or an IPv6 /64.
// It is safe for concurrent use.
type Admission struct {
	now   func() time.Time
	rate  float64
	burst float64

	mu      sync.Mutex
	order   *list.List // front: most recently used
	sources map[netip.Prefix]*list.Element
	keys    map[sourceKey]*list.Element

	stats AdmissionStats
}

// AdmissionStats counts what the guard decided, for the relay's metrics. Every field only grows.
type AdmissionStats struct {
	Admitted, RateLimited, Penalized atomic.Uint64
	// Unverified counts QUIC connections refused because their source address was not proven by a Retry.
	Unverified atomic.Uint64
	// QUICRetries counts the stateless Retry packets sent to prove a source address (F2).
	QUICRetries atomic.Uint64
	// SourcePenalties and KeyPenalties count failed handshakes and unknown keys that started or extended a block (F7).
	SourcePenalties, KeyPenalties atomic.Uint64
	// Evictions counts entries dropped because the table was full (maxTrackedSources).
	Evictions atomic.Uint64
}

// Stats returns the guard's counters.
func (a *Admission) Stats() *AdmissionStats { return &a.stats }

// Capacity is the most entries the admission table holds.
func Capacity() int { return maxTrackedSources }

// Tracked is the number of sources and (source, key) penalties in the table.
func (a *Admission) Tracked() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.order.Len()
}

type sourceKey struct {
	source netip.Prefix
	keyID  string
}

type bucket struct {
	source       netip.Prefix
	key          *sourceKey // set for a (source, key) penalty entry
	tokens       float64
	last         time.Time
	blockedUntil time.Time
	failures     int
	lastFailure  time.Time
}

// NewAdmission returns a guard with the design limits. now is the clock; nil means time.Now.
func NewAdmission(now func() time.Time) *Admission {
	if now == nil {
		now = time.Now
	}
	return &Admission{
		now:     now,
		rate:    HandshakesPerSecondPerIP,
		burst:   HandshakesPerSecondPerIP,
		order:   list.New(),
		sources: make(map[netip.Prefix]*list.Element),
		keys:    make(map[sourceKey]*list.Element),
	}
}

// SourceOf is the admission source of an address: the address itself for IPv4, its /64 for IPv6.
func SourceOf(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, _ := ip.Prefix(64)
	return p
}

// Admit takes one handshake token for ip's source. It returns ErrPenalized while the source is blocked and
// ErrRateLimited when its bucket is empty. An invalid address is refused.
func (a *Admission) Admit(ip netip.Addr) error {
	if !ip.IsValid() {
		a.stats.RateLimited.Add(1)
		return ErrRateLimited
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	b := a.sourceLocked(SourceOf(ip), now)
	if now.Before(b.blockedUntil) {
		a.stats.Penalized.Add(1)
		return ErrPenalized
	}
	b.tokens = min(a.burst, b.tokens+now.Sub(b.last).Seconds()*a.rate)
	b.last = now
	if b.tokens < 1 {
		a.stats.RateLimited.Add(1)
		return ErrRateLimited
	}
	b.tokens--
	a.stats.Admitted.Add(1)
	return nil
}

// Failed records a failed mTLS handshake from ip and blocks its source with backoff: FirstFailurePenalty, doubling
// on each further failure within failureMemory, up to FailedMTLSPenalty.
func (a *Admission) Failed(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.stats.SourcePenalties.Add(1)
	a.failLocked(a.sourceLocked(SourceOf(ip), now), now)
}

// FailedKey records that ip presented a key the relay does not know. Only that key from that source is blocked, with
// the same backoff; other keys behind the same address are not affected (audit F7).
func (a *Admission) FailedKey(ip netip.Addr, keyID string) {
	if !ip.IsValid() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.stats.KeyPenalties.Add(1)
	a.failLocked(a.keyLocked(sourceKey{source: SourceOf(ip), keyID: keyID}, now), now)
}

// Blocked reports whether ip's source is currently under a penalty.
func (a *Admission) Blocked(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.sources[SourceOf(ip)]
	return ok && a.now().Before(e.Value.(*bucket).blockedUntil)
}

// KeyBlocked reports whether keyID from ip's source is under a penalty.
func (a *Admission) KeyBlocked(ip netip.Addr, keyID string) bool {
	if !ip.IsValid() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.keys[sourceKey{source: SourceOf(ip), keyID: keyID}]
	return ok && a.now().Before(e.Value.(*bucket).blockedUntil)
}

func (a *Admission) failLocked(b *bucket, now time.Time) {
	if now.Sub(b.lastFailure) > failureMemory {
		b.failures = 0
	}
	b.failures++
	b.lastFailure = now
	penalty := FirstFailurePenalty << min(b.failures-1, 6)
	b.blockedUntil = now.Add(min(penalty, FailedMTLSPenalty))
}

func (a *Admission) sourceLocked(src netip.Prefix, now time.Time) *bucket {
	if e, ok := a.sources[src]; ok {
		a.order.MoveToFront(e)
		return e.Value.(*bucket)
	}
	b := &bucket{source: src, tokens: a.burst, last: now}
	a.sources[src] = a.insertLocked(b)
	return b
}

func (a *Admission) keyLocked(k sourceKey, now time.Time) *bucket {
	if e, ok := a.keys[k]; ok {
		a.order.MoveToFront(e)
		return e.Value.(*bucket)
	}
	b := &bucket{source: k.source, key: &k, last: now}
	a.keys[k] = a.insertLocked(b)
	return b
}

// insertLocked adds b as the most recently used entry and evicts the least recently used one when the table is full.
func (a *Admission) insertLocked(b *bucket) *list.Element {
	if a.order.Len() >= maxTrackedSources {
		old := a.order.Back()
		ob := old.Value.(*bucket)
		if ob.key != nil {
			delete(a.keys, *ob.key)
		} else {
			delete(a.sources, ob.source)
		}
		a.order.Remove(old)
		a.stats.Evictions.Add(1)
	}
	return a.order.PushFront(b)
}

// tracked is the number of entries, for tests.
func (a *Admission) tracked() int { return a.Tracked() }
