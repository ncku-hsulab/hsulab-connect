package relay

import (
	"crypto/sha256"
	"sync"
	"time"
)

// Limits on what one daemon may make the relay do (PROTOCOL.md 12.21, audit F5). A normal daemon sends a few control
// messages a minute (a metrics sample every 2 s while watched), so these bounds only stop a compromised or broken one.
const (
	// controlRate and controlBurst bound the control messages of one carrier. Messages above the bound are dropped
	// and counted; the carrier stays up.
	controlRate  = 20.0
	controlBurst = 100.0
	// proofCacheFor is how long one directory proof answer is reused for every machine that asks.
	proofCacheFor = 5 * time.Second
	// Grant notices: at most grantNoticeBurst per owner, refilled at one per grantNoticeEvery; a notice already
	// forwarded within grantNoticeDedupe is not forwarded again.
	grantNoticeBurst  = 10
	grantNoticeEvery  = 6 * time.Second
	grantNoticeDedupe = 10 * time.Minute
)

// controlBucket is one carrier's control-message bucket. Only the carrier's control loop uses it.
type controlBucket struct {
	tokens float64
	last   time.Time
}

// take reports whether one more message is allowed at now.
func (b *controlBucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = controlBurst
	} else {
		b.tokens = min(controlBurst, b.tokens+now.Sub(b.last).Seconds()*controlRate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// noticeGate dedupes and rate-limits grant notices per machine.
type noticeGate struct {
	mu   sync.Mutex
	seen map[[32]byte]time.Time
	per  map[string]*controlBucket
}

// allow reports whether a notice from machineID is forwarded at now: not a repeat, and within the rate of its owner
// (rateKey; the machine itself when it has no owner), so many machines of one owner cannot spam that owner.
func (g *noticeGate) allow(machineID, rateKey string, notice []byte, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen == nil {
		g.seen, g.per = map[[32]byte]time.Time{}, map[string]*controlBucket{}
	}
	for k, at := range g.seen {
		if now.Sub(at) > grantNoticeDedupe {
			delete(g.seen, k)
		}
	}
	h := sha256.Sum256(append([]byte(machineID+"\x00"), notice...))
	if _, dup := g.seen[h]; dup {
		return false
	}
	if rateKey == "" {
		rateKey = machineID
	}
	b := g.per[rateKey]
	if b == nil {
		b = &controlBucket{tokens: grantNoticeBurst, last: now}
		g.per[rateKey] = b
	}
	b.tokens = min(grantNoticeBurst, b.tokens+float64(now.Sub(b.last))/float64(grantNoticeEvery))
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	g.seen[h] = now
	return true
}

// proofCache shares one directory proof fetch among the machines that ask at once, and reuses its answer for
// proofCacheFor.
type proofCache struct {
	mu       sync.Mutex
	inflight chan struct{}
	at       time.Time
	bundle   proofBundle
	err      error
}
