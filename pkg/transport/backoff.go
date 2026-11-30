package transport

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Backoff is the reconnect delay of section 8.3: ReconnectBackoffMin, doubling up to
// ReconnectBackoffMax, with equal jitter so that each delay lies in [base/2, base]. A connection
// that stayed up for ReconnectResetAfter resets the sequence. The zero value uses the package
// constants. Backoff is not safe for concurrent use; one reconnect loop owns it.
type Backoff struct {
	Min, Max, ResetAfter time.Duration
	// Rand returns a number in [0, 1). Nil uses crypto/rand.
	Rand func() float64

	attempts int
}

// Next returns the delay before the next attempt and advances the sequence.
func (b *Backoff) Next() time.Duration {
	lo, hi := b.Min, b.Max
	if lo <= 0 {
		lo = ReconnectBackoffMin
	}
	if hi <= 0 {
		hi = ReconnectBackoffMax
	}
	base := lo
	for range b.attempts {
		if base >= hi {
			break
		}
		base *= 2
	}
	base = min(base, hi)
	b.attempts++
	half := base / 2
	return half + time.Duration(b.rand()*float64(base-half))
}

// Connected tells the backoff how long the last connection stayed up. It resets the sequence
// when that was at least ResetAfter.
func (b *Backoff) Connected(upFor time.Duration) {
	reset := b.ResetAfter
	if reset <= 0 {
		reset = ReconnectResetAfter
	}
	if upFor >= reset {
		b.attempts = 0
	}
}

// Attempts reports how many delays have been returned since the last reset.
func (b *Backoff) Attempts() int { return b.attempts }

func (b *Backoff) rand() float64 {
	if b.Rand != nil {
		return b.Rand()
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0.5
	}
	return float64(binary.BigEndian.Uint64(buf[:])>>11) / (1 << 53)
}
