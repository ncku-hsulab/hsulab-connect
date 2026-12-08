package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Uplink batches (PROTOCOL.md section 7): presence, audit and reports go to connect-api at most
// every uplinkInterval. Presence goes every interval even when empty, as the relay heartbeat. A failed batch is kept and retried. A batch that connect-api rejects with
// a client error is dropped, so one bad item cannot block the queue.
const (
	uplinkInterval   = 10 * time.Second
	uplinkBatchLimit = 1000
	uplinkQueueLimit = 10000
	uplinkPostLimit  = 2 * time.Second
)

// errPermanent marks a batch that connect-api rejected for good.
var errPermanent = errors.New("relay: uplink batch rejected")

// presenceItem is one transition, in the shape of PROTOCOL.md section 7.
type presenceItem struct {
	MachineID string   `json:"machineId"`
	Online    bool     `json:"online"`
	Transport string   `json:"transport"`
	Addrs     []string `json:"addrs"`
	At        string   `json:"at"`
}

// auditItem is one audit event, in the shape of PROTOCOL.md section 7.
type auditItem struct {
	At        string `json:"at"`
	MachineID string `json:"machineId"`
	Action    string `json:"action"`
	Transport string `json:"transport"`
	// UserID and GrantID name the requester of a data stream (browser streams); empty for machine sessions.
	UserID  string `json:"userId,omitempty"`
	GrantID string `json:"grantId,omitempty"`
	// KeyID is the terminal key of a browser stream, SessionID the relay's ID of the stream, SourceIP the client
	// address (PROTOCOL.md 12.8). Reason is the refusal code of a browser.refused item; Count is set on an
	// aggregated refusal item (the refusals it stands for).
	KeyID     string `json:"keyId,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	SourceIP  string `json:"sourceIp,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Count     uint64 `json:"count,omitempty"`
}

// uplink queues outgoing batches and posts them to connect-api.
type uplink struct {
	r      *Relay
	base   string
	client *http.Client

	presenceQ []presenceItem
	auditQ    []auditItem
	reportQ   []map[string]any
	// auditDroppedUnlogged counts audit events dropped at the queue limit since the last log line (uplinkMu).
	auditDroppedUnlogged uint64
}

func newUplink(r *Relay, base string, client *http.Client) *uplink {
	return &uplink{r: r, base: base, client: client}
}

// presence queues a transition. Presence is sent only on change, as connect-api writes only changes.
func (u *uplink) presence(machineID string, online bool, transport string, addrs []string, at time.Time) {
	if addrs == nil {
		addrs = []string{}
	}
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	u.presenceQ = appendBounded(u.presenceQ, presenceItem{
		MachineID: machineID, Online: online, Transport: transport, Addrs: addrs,
		At: at.UTC().Format("2006-01-02T15:04:05Z"),
	}, u.r.metrics.uplinkDropped)
}

// audit queues an audit event for a machine session.
func (u *uplink) audit(action, machineID, transport string) {
	u.auditEvent(auditItem{At: nowString(), MachineID: machineID, Action: action, Transport: transport})
}

// auditEvent queues one audit event.
func (u *uplink) auditEvent(item auditItem) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	if len(u.auditQ) >= uplinkQueueLimit {
		// An audit event is never dropped silently: it is counted here and logged at the next flush.
		u.r.metrics.auditDropped.Inc()
		u.auditDroppedUnlogged++
	}
	u.auditQ = appendBounded(u.auditQ, item, u.r.metrics.uplinkDropped)
}

// report queues a typed report (inventory, host keys, policy results, command results, grant
// notices, route state). Each item carries a "type" field.
func (u *uplink) report(item map[string]any) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	u.reportQ = appendBounded(u.reportQ, item, u.r.metrics.uplinkDropped)
}

// appendBounded appends to a queue and drops the oldest item at the limit.
func appendBounded[T any](q []T, item T, dropped *counter) []T {
	if len(q) >= uplinkQueueLimit {
		q = q[1:]
		dropped.Add(1)
	}
	return append(q, item)
}

// run flushes the queues every uplinkInterval until ctx ends.
func (u *uplink) run(ctx context.Context) {
	t := time.NewTicker(uplinkInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// The final flush runs from Relay.shutdown, so that it happens once and after streams end.
			return
		case <-t.C:
			u.flush(ctx)
		}
	}
}

// flush posts every queue once. Each queue is taken, posted, and restored on a retryable failure.
func (u *uplink) flush(ctx context.Context) {
	for _, item := range u.r.refusals.drain(nowString()) {
		u.auditEvent(item)
	}
	u.r.uplinkMu.Lock()
	if n := u.auditDroppedUnlogged; n > 0 {
		u.auditDroppedUnlogged = 0
		u.r.log.Warn("audit events dropped at the uplink queue limit", "count", n)
	}
	presence := takeBatch(&u.presenceQ)
	audit := takeBatch(&u.auditQ)
	reports := takeBatch(&u.reportQ)
	u.r.uplinkMu.Unlock()

	// Presence is posted on every flush, empty or not: connect-api reads any presence batch as the
	// relay's heartbeat (relayHealthy), and stable connections produce no transitions for hours.
	if presence == nil {
		presence = []presenceItem{}
	}
	u.post(ctx, "presence", "/internal/presence", presence, func() { u.restorePresence(presence) })
	if len(audit) > 0 {
		u.post(ctx, "audit", "/internal/audit", audit, func() { u.restoreAudit(audit) })
	}
	if len(reports) > 0 {
		u.post(ctx, "reports", "/internal/reports", reports, func() { u.restoreReports(reports) })
	}
}

// takeBatch removes up to uplinkBatchLimit items from the front of a queue.
func takeBatch[T any](q *[]T) []T {
	n := min(len(*q), uplinkBatchLimit)
	out := append([]T(nil), (*q)[:n]...)
	*q = (*q)[n:]
	return out
}

// restore puts a failed batch back at the front of its queue, respecting the queue limit.
func (u *uplink) restorePresence(items []presenceItem) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	u.presenceQ = prependBounded(items, u.presenceQ, u.r.metrics.uplinkDropped)
}

func (u *uplink) restoreAudit(items []auditItem) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	if over := len(items) + len(u.auditQ) - uplinkQueueLimit; over > 0 {
		u.r.metrics.auditDropped.Add(uint64(over)) //nolint:gosec // positive by the check above
		u.auditDroppedUnlogged += uint64(over)     //nolint:gosec // positive by the check above
	}
	u.auditQ = prependBounded(items, u.auditQ, u.r.metrics.uplinkDropped)
}

func (u *uplink) restoreReports(items []map[string]any) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	u.reportQ = prependBounded(items, u.reportQ, u.r.metrics.uplinkDropped)
}

func prependBounded[T any](front, q []T, dropped *counter) []T {
	out := append(append([]T(nil), front...), q...)
	if len(out) > uplinkQueueLimit {
		dropped.Add(uint64(len(out) - uplinkQueueLimit)) //nolint:gosec // positive by the check above
		out = out[len(out)-uplinkQueueLimit:]
	}
	return out
}

// post sends one batch. A client error drops the batch; a server or network error calls restore.
func (u *uplink) post(ctx context.Context, channel, path string, body any, restore func()) {
	err := u.send(ctx, path, body)
	switch {
	case err == nil:
		if u.r.uplinkFailures.Recover(channel) {
			u.r.log.Info("uplink recovered", "channel", channel)
		}
		return
	case errors.Is(err, errPermanent):
		u.r.log.Warn("uplink batch dropped", "channel", channel, "error", err.Error())
		u.r.metrics.uplinkFailures.Inc(channel)
	default:
		u.r.metrics.uplinkFailures.Inc(channel)
		// One line per failure run per channel; the retries that follow are debug.
		if u.r.uplinkFailures.Fail(channel, err.Error()) {
			u.r.log.Warn("uplink retry scheduled", "channel", channel, "error", err.Error())
		} else {
			u.r.log.Debug("uplink still failing", "channel", channel, "error", err.Error())
		}
		restore()
	}
}

// send posts a JSON batch and accepts any 2xx answer.
func (u *uplink) send(ctx context.Context, path string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return errPermanent
	}
	rctx, cancel := context.WithTimeout(ctx, uplinkPostLimit*5)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, u.base+path, bytes.NewReader(raw))
	if err != nil {
		return errPermanent
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
		return fmt.Errorf("%w: status %d", errPermanent, resp.StatusCode)
	default:
		return fmt.Errorf("uplink status %d", resp.StatusCode)
	}
}
