package transportserver

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Admission limits of the relay. A change to one is a design change (PROTOCOL.md section 8).
const (

	// HandshakesPerSecondPerIP is the admission limit for new connections from one source IP.
	HandshakesPerSecondPerIP = 10
	// FailedMTLSPenalty is how long a source IP is blocked after a failed mTLS handshake.
	FailedMTLSPenalty = 60 * time.Second
)

// Admission errors. Both mean the new connection is refused before its handshake completes.
var (
	ErrRateLimited = errors.New("transport: too many handshakes from this source address")
	ErrPenalized   = errors.New("transport: source address is blocked after a failed mTLS handshake")
)

// maxTrackedAddrs bounds the per-address state. Idle entries are pruned when it is exceeded.
const maxTrackedAddrs = 4096

// Admission is the relay's handshake guard. It is a per-source-IP token bucket
// (HandshakesPerSecondPerIP) plus a penalty after a failed mTLS handshake (FailedMTLSPenalty).
// It is safe for concurrent use.
type Admission struct {
	now     func() time.Time
	rate    float64
	burst   float64
	penalty time.Duration

	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
}

type bucket struct {
	tokens       float64
	last         time.Time
	blockedUntil time.Time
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
		penalty: FailedMTLSPenalty,
		buckets: make(map[netip.Addr]*bucket),
	}
}

// Admit takes one handshake token for ip. It returns ErrPenalized while ip is blocked and
// ErrRateLimited when its bucket is empty. An invalid address is refused.
func (a *Admission) Admit(ip netip.Addr) error {
	if !ip.IsValid() {
		return ErrRateLimited
	}
	ip = ip.Unmap()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	b := a.bucketLocked(ip, now)
	if now.Before(b.blockedUntil) {
		return ErrPenalized
	}
	b.tokens = min(a.burst, b.tokens+now.Sub(b.last).Seconds()*a.rate)
	b.last = now
	if b.tokens < 1 {
		return ErrRateLimited
	}
	b.tokens--
	return nil
}

// Failed records a failed mTLS handshake from ip and blocks it for the penalty duration.
func (a *Admission) Failed(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	b := a.bucketLocked(ip, now)
	b.blockedUntil = now.Add(a.penalty)
}

// Blocked reports whether ip is currently under a penalty.
func (a *Admission) Blocked(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, ok := a.buckets[ip.Unmap()]
	return ok && a.now().Before(b.blockedUntil)
}

func (a *Admission) bucketLocked(ip netip.Addr, now time.Time) *bucket {
	if b, ok := a.buckets[ip]; ok {
		return b
	}
	if len(a.buckets) >= maxTrackedAddrs {
		a.pruneLocked(now)
	}
	b := &bucket{tokens: a.burst, last: now}
	a.buckets[ip] = b
	return b
}

// pruneLocked drops addresses that are not penalized and have been idle for a while.
func (a *Admission) pruneLocked(now time.Time) {
	for ip, b := range a.buckets {
		if !now.Before(b.blockedUntil) && now.Sub(b.last) > time.Minute {
			delete(a.buckets, ip)
		}
	}
}
