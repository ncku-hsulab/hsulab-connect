package notifybridge

import (
	"context"
	"log/slog"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// OutboxFallback is how often a bridge outbox sender reads while notifications arrive. New rows wake it at once
// (trigger connect_wake_outbox), and it sets a timer for the next row that becomes due and for its own rate gates,
// so this read only covers something a missed notification left behind.
const OutboxFallback = 30 * time.Second

// minOutboxWait keeps a gate that is already due from turning the loop into a spin.
const minOutboxWait = 50 * time.Millisecond

// OutboxLoop is one sender of a bridge_outbox channel.
type OutboxLoop struct {
	Store   *store.Store
	Log     *slog.Logger
	Channel string
	// Poll is the read interval while the wake listener is down.
	Poll time.Duration
	// Flush sends what is due and allowed now.
	Flush func(ctx context.Context) error
	// Gate is when the sender's own limits next allow a send it held back (zero when it held none back).
	Gate func() time.Time
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Run flushes until ctx is done: when the channel gets rows (from any replica), when a queued row becomes due,
// when a gate opens, and every OutboxFallback. While the listener is down it flushes every Poll instead.
func (l OutboxLoop) Run(ctx context.Context) {
	now := l.Now
	if now == nil {
		now = time.Now
	}
	timer := time.NewTimer(l.Poll)
	defer timer.Stop()
	for {
		listening := l.Store.Listening()
		woken := l.Store.Wake(store.TopicOutbox + l.Channel)
		if err := l.Flush(ctx); err != nil && ctx.Err() == nil {
			l.Log.Warn(l.Channel+" flush failed", "error", err.Error())
		}
		wait := l.Poll
		if listening {
			wait = l.next(ctx, now())
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-woken:
		case <-timer.C:
		}
	}
}

// next is the wait until the earliest of: the next queued row's due time, the sender's gate, OutboxFallback.
func (l OutboxLoop) next(ctx context.Context, now time.Time) time.Duration {
	wait := OutboxFallback
	if due, err := l.Store.Queries().NextBridgeOutboxDue(ctx, l.Channel); err == nil && due.Valid {
		wait = min(wait, due.Time.Sub(now))
	}
	if gate := l.Gate(); !gate.IsZero() {
		wait = min(wait, gate.Sub(now))
	}
	return max(wait, minOutboxWait)
}
