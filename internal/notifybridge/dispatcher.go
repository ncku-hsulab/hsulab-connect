package notifybridge

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Limits from P3: at most one request per 10 s, 200 events per request, 2,000 events per hour.
const (
	MinInterval    = 10 * time.Second
	MaxBatch       = 200
	MaxEventsPerHr = 2000
	// dispatchPeriod is the read interval while the wake listener is down (see OutboxLoop).
	dispatchPeriod = 2 * time.Second
	notifyPath     = "/api/v1/connect-bridge/notify"
	// credentialRetry is how long a rejected bridge credential pauses sending (see Portal P1-P5).
	credentialRetry = 10 * time.Minute
)

// Dispatcher sends queued notify events to Portal.
type Dispatcher struct {
	st     *store.Store
	bridge *Bridge
	log    *slog.Logger
	now    func() time.Time

	lastSent     time.Time
	blockedUntil time.Time
	hourStart    time.Time
	hourCount    int
	batchLimit   int
	// gate is when the limits next allow a send that the last Flush held back (zero: none held back).
	gate time.Time
}

// NewDispatcher creates the sender. now may be nil.
func NewDispatcher(st *store.Store, bridge *Bridge, log *slog.Logger, now func() time.Time) *Dispatcher {
	if now == nil {
		now = time.Now
	}
	return &Dispatcher{st: st, bridge: bridge, log: log, now: now, batchLimit: MaxBatch}
}

// Run sends batches until ctx is done: at once when an event is queued, and when a retry or a limit comes due.
func (d *Dispatcher) Run(ctx context.Context) {
	OutboxLoop{
		Store: d.st, Log: d.log, Channel: "notify", Poll: dispatchPeriod, Now: d.now,
		Flush: d.Flush, Gate: d.Gate,
	}.Run(ctx)
}

// Gate is when the limits next allow a send that the last Flush held back, or zero.
func (d *Dispatcher) Gate() time.Time { return d.gate }

// Flush sends at most one batch if the rate limits allow.
func (d *Dispatcher) Flush(ctx context.Context) error {
	now := d.now()
	d.gate = time.Time{}
	if now.Before(d.blockedUntil) {
		d.gate = d.blockedUntil
		return nil
	}
	if !d.lastSent.IsZero() && now.Sub(d.lastSent) < MinInterval {
		d.gate = d.lastSent.Add(MinInterval)
		return nil
	}
	if now.Sub(d.hourStart) >= time.Hour {
		d.hourStart = now
		d.hourCount = 0
	}
	budget := MaxEventsPerHr - d.hourCount
	if budget <= 0 {
		d.gate = d.hourStart.Add(time.Hour)
		return nil
	}
	limit := min(budget, d.batchLimit)
	rows, err := d.st.Queries().ListDueNotifyOutbox(ctx, int32(limit)) //nolint:gosec // limit is capped at MaxBatch
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	events := make([]json.RawMessage, 0, len(rows))
	for _, r := range rows {
		events = append(events, r.Payload)
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	d.lastSent = now
	if len(rows) == limit {
		// A full batch: more may be due, after the interval.
		d.gate = now.Add(MinInterval)
	}
	resp, err := d.bridge.Post(ctx, notifyPath, body)
	if err != nil {
		return d.retryAll(ctx, rows, "transport error", 0)
	}
	switch resp.Status {
	case http.StatusOK, http.StatusAccepted:
		d.hourCount += len(rows)
		d.logDropped(resp.Body)
		// accepted, duplicates and dropped are all final: Portal does not want dropped events again.
		for _, r := range rows {
			if _, err := d.st.Queries().MarkBridgeOutboxDone(ctx, r.ID); err != nil {
				return err
			}
		}
		return nil
	case http.StatusBadRequest:
		// The batch is well formed by construction, so a 400 is permanent. Dropping it keeps the
		// queue from retrying the same bytes forever.
		d.log.Error("notify batch rejected by portal", "code", "invalid_request", "events", len(rows))
		return d.markAllDone(ctx, rows)
	case http.StatusUnauthorized, http.StatusForbidden:
		d.blockedUntil = now.Add(credentialRetry)
		d.log.Error("notify credential rejected by portal", "code", "credential_rejected")
		return d.retryAll(ctx, rows, "credential rejected", credentialRetry)
	case http.StatusRequestEntityTooLarge:
		// Halve the batch until Portal accepts it.
		d.batchLimit = max(1, len(rows)/2)
		return d.retryAll(ctx, rows, "body too large", 0)
	case http.StatusTooManyRequests:
		wait := resp.RetryAfter
		if wait <= 0 {
			wait = MinInterval
		}
		d.blockedUntil = now.Add(wait)
		return d.retryAll(ctx, rows, "rate limited", wait)
	default:
		return d.retryAll(ctx, rows, "status "+itoa(resp.Status), 0)
	}
}

// logDropped records the reasons Portal gave for dropped events. Only IDs and reason codes are logged.
func (d *Dispatcher) logDropped(body []byte) {
	var out struct {
		Dropped []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		} `json:"dropped"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return
	}
	for _, dr := range out.Dropped {
		d.log.Warn("notify event dropped by portal", "event", dr.ID, "reason", dr.Reason)
	}
}

func (d *Dispatcher) markAllDone(ctx context.Context, rows []db.BridgeOutbox) error {
	for _, r := range rows {
		if _, err := d.st.Queries().MarkBridgeOutboxDone(ctx, r.ID); err != nil {
			return err
		}
	}
	return nil
}

func (d *Dispatcher) retryAll(ctx context.Context, rows []db.BridgeOutbox, reason string, minDelay time.Duration) error {
	for _, r := range rows {
		delay := Backoff(r.Attempts + 1)
		if minDelay > delay {
			delay = minDelay
		}
		if _, err := d.st.Queries().MarkBridgeOutboxRetry(ctx, db.MarkBridgeOutboxRetryParams{
			ID:            r.ID,
			NextAttemptAt: pgTime(d.now().Add(delay)),
			LastError:     pgText(reason),
		}); err != nil {
			return err
		}
	}
	return nil
}
