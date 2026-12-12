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

// Uplink batches (PROTOCOL.md section 7, 12.21): presence, audit and reports go to connect-api at most every
// uplinkInterval. Presence goes every interval even when empty, as the relay heartbeat. A failed batch is kept and
// retried. A batch is cut to connect-api's limits by count and by bytes. A batch connect-api rejects with a client error
// is split and resent in halves, so only the item it refuses is dropped, never the others (audit F4).
//
// A result someone waits for on screen (resultTypes) does not wait for the tick: the report queue is posted
// resultDelay after it arrives, in order, with whatever else is queued by then (PROTOCOL.md 12.27).
const (
	uplinkInterval = 10 * time.Second
	// resultDelay gathers the results of a burst (a change applied by many machines) into one post.
	resultDelay      = 25 * time.Millisecond
	uplinkQueueLimit = 10000
	uplinkPostLimit  = 2 * time.Second
	// uplinkBatchBytes keeps a batch under connect-api's 4 MiB body limit (internalfeed decodeList).
	uplinkBatchBytes = 3 << 20
	// maxReportItemBytes refuses one report above this size before it is queued.
	maxReportItemBytes = 1 << 20
	// maxQueuedReportsPerMachine bounds the reports one machine holds in the queue, so one machine cannot crowd out
	// the others' results.
	maxQueuedReportsPerMachine = 200
)

// Batch counts: connect-api's MaxPresenceBatch, MaxAuditBatch and MaxReportBatch.
const (
	presenceBatchLimit = 1000
	auditBatchLimit    = 1000
	reportBatchLimit   = 500
)

// resultTypes are the reports that answer a person's action: a signed version applied, a command run, an account
// created or removed. They are posted at once rather than on the next tick.
var resultTypes = map[string]bool{
	"policy_result": true, "command_result": true, "account_create_result": true, "account_removal_result": true,
}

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
	auditOnly bool // Standalone web terminals must never publish a relay heartbeat.
	r         *Relay
	base      string
	client    *http.Client

	presenceQ []presenceItem
	auditQ    []auditItem
	reportQ   []queuedReport
	// reportsOf counts the queued reports of each machine (uplinkMu).
	reportsOf map[string]int
	// auditDroppedUnlogged counts audit events dropped at the queue limit since the last log line (uplinkMu).
	auditDroppedUnlogged uint64
	// results wakes run when a result is queued (resultTypes); one pending wake is enough.
	results chan struct{}
}

// queuedReport is one report with its encoded form, so the batch is cut by bytes without encoding it twice.
type queuedReport struct {
	machineID string
	raw       json.RawMessage
}

func newUplink(r *Relay, base string, client *http.Client) *uplink {
	return &uplink{r: r, base: base, client: client, reportsOf: map[string]int{}, results: make(chan struct{}, 1)}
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
	}, u.dropper("presence"))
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
		// An audit event is never dropped silently: it is counted (by appendBounded) and logged at the next flush.
		u.auditDroppedUnlogged++
	}
	u.auditQ = appendBounded(u.auditQ, item, u.dropper("audit"))
}

// report queues a typed report (inventory, host keys, policy results, command results, grant
// notices, route state). Each item carries a "type" field. A report above maxReportItemBytes, or one more from a
// machine that already holds maxQueuedReportsPerMachine, is dropped and counted.
func (u *uplink) report(item map[string]any) {
	raw, err := json.Marshal(item)
	if err != nil || len(raw) > maxReportItemBytes {
		u.r.metrics.uplinkDropped.Inc("reports")
		u.r.metrics.limitDrops.Inc(limitReportSize)
		return
	}
	machineID, _ := item["machineId"].(string)
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	if u.reportsOf[machineID] >= maxQueuedReportsPerMachine {
		u.r.metrics.uplinkDropped.Inc("reports")
		u.r.metrics.limitDrops.Inc(limitReportsPerMach)
		return
	}
	if len(u.reportQ) >= uplinkQueueLimit {
		u.forgetReport(u.reportQ[0])
		u.reportQ = u.reportQ[1:]
		u.dropper("reports")(1)
	}
	u.reportQ = append(u.reportQ, queuedReport{machineID: machineID, raw: raw})
	u.reportsOf[machineID]++
	if kind, _ := item["type"].(string); resultTypes[kind] {
		select {
		case u.results <- struct{}{}:
		default:
		}
	}
}

// forgetReport takes a report off its machine's count (uplinkMu).
func (u *uplink) forgetReport(q queuedReport) {
	if u.reportsOf[q.machineID]--; u.reportsOf[q.machineID] <= 0 {
		delete(u.reportsOf, q.machineID)
	}
}

// dropper returns the function that counts items of a channel dropped at the queue limit.
func (u *uplink) dropper(channel string) func(n uint64) {
	return func(n uint64) {
		u.r.metrics.uplinkDropped.Add(n, channel)
		u.r.metrics.limitDrops.Add(n, limitUplinkQueue)
	}
}

// queueLengths returns the queued presence, audit and report items.
func (u *uplink) queueLengths() (presence, audit, reports int) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	return len(u.presenceQ), len(u.auditQ), len(u.reportQ)
}

// appendBounded appends to a queue and drops the oldest item at the limit.
func appendBounded[T any](q []T, item T, dropped func(n uint64)) []T {
	if len(q) >= uplinkQueueLimit {
		q = q[1:]
		dropped(1)
	}
	return append(q, item)
}

// run flushes the queues every uplinkInterval, and the report queue resultDelay after a result arrives, until ctx
// ends.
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
		case <-u.results:
			select {
			case <-ctx.Done():
				return
			case <-time.After(resultDelay):
			}
			u.flushReports(ctx)
		}
	}
}

// flushReports posts the report queue now, batch by batch, in order. It stops at a batch that failed and was put
// back; the next tick retries it.
func (u *uplink) flushReports(ctx context.Context) {
	for {
		u.r.uplinkMu.Lock()
		reports := u.takeReports()
		u.r.uplinkMu.Unlock()
		if len(reports) == 0 {
			return
		}
		failed := false
		postSplit(ctx, u, "reports", "/internal/reports", reports, func(items []queuedReport) {
			failed = true
			u.restoreReports(items)
		})
		if failed {
			return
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
	presence := takeBatch(&u.presenceQ, presenceBatchLimit)
	audit := takeBatch(&u.auditQ, auditBatchLimit)
	reports := u.takeReports()
	u.r.uplinkMu.Unlock()

	// Presence is posted on every flush, empty or not: connect-api reads any presence batch as the
	// relay's heartbeat (relayHealthy), and stable connections produce no transitions for hours.
	if presence == nil {
		presence = []presenceItem{}
	}
	if !u.auditOnly {
		postSplit(ctx, u, "presence", "/internal/presence", presence, u.restorePresence)
	}
	if len(audit) > 0 {
		postSplit(ctx, u, "audit", "/internal/audit", audit, u.restoreAudit)
	}
	if !u.auditOnly && len(reports) > 0 {
		postSplit(ctx, u, "reports", "/internal/reports", reports, u.restoreReports)
	}
}

// takeBatch removes up to limit items from the front of a queue. Presence and audit items are small and fixed in
// shape, so their count bounds their bytes.
func takeBatch[T any](q *[]T, limit int) []T {
	n := min(len(*q), limit)
	out := append([]T(nil), (*q)[:n]...)
	*q = (*q)[n:]
	return out
}

// takeReports removes the next report batch: at most reportBatchLimit items and uplinkBatchBytes (uplinkMu).
func (u *uplink) takeReports() []queuedReport {
	n, size := 0, 0
	for n < len(u.reportQ) && n < reportBatchLimit {
		if n > 0 && size+len(u.reportQ[n].raw)+1 > uplinkBatchBytes {
			break
		}
		size += len(u.reportQ[n].raw) + 1
		n++
	}
	out := append([]queuedReport(nil), u.reportQ[:n]...)
	u.reportQ = u.reportQ[n:]
	for _, q := range out {
		u.forgetReport(q)
	}
	return out
}

// MarshalJSON sends a queued report as the item it encodes.
func (q queuedReport) MarshalJSON() ([]byte, error) { return q.raw, nil }

// restore puts a failed batch back at the front of its queue, respecting the queue limit.
func (u *uplink) restorePresence(items []presenceItem) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	u.presenceQ = prependBounded(items, u.presenceQ, u.dropper("presence"))
}

func (u *uplink) restoreAudit(items []auditItem) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	if over := len(items) + len(u.auditQ) - uplinkQueueLimit; over > 0 {
		u.auditDroppedUnlogged += uint64(over)
	}
	u.auditQ = prependBounded(items, u.auditQ, u.dropper("audit"))
}

func (u *uplink) restoreReports(items []queuedReport) {
	u.r.uplinkMu.Lock()
	defer u.r.uplinkMu.Unlock()
	for _, q := range items {
		u.reportsOf[q.machineID]++
	}
	all := append(append([]queuedReport(nil), items...), u.reportQ...)
	if over := len(all) - uplinkQueueLimit; over > 0 {
		for _, q := range all[:over] {
			u.forgetReport(q)
		}
		all = all[over:]
		u.dropper("reports")(uint64(over))
	}
	u.reportQ = all
}

func prependBounded[T any](front, q []T, dropped func(n uint64)) []T {
	out := append(append([]T(nil), front...), q...)
	if len(out) > uplinkQueueLimit {
		dropped(uint64(len(out) - uplinkQueueLimit)) //nolint:gosec // positive by the check above
		out = out[len(out)-uplinkQueueLimit:]
	}
	return out
}

// postSplit sends one batch. A server or network error restores it. A client error splits it into halves that are sent
// on their own, so only the item connect-api refuses is dropped (audit F4).
func postSplit[T any](ctx context.Context, u *uplink, channel, path string, items []T, restore func([]T)) {
	err := u.send(ctx, path, items)
	if errors.Is(err, errPermanent) && len(items) > 1 {
		half := len(items) / 2
		postSplit(ctx, u, channel, path, items[:half], restore)
		postSplit(ctx, u, channel, path, items[half:], restore)
		return
	}
	u.settle(channel, err, func() { restore(items) })
}

// settle records the outcome of one post. A client error drops the (single-item) batch; a server or network error
// calls restore.
func (u *uplink) settle(channel string, err error, restore func()) {
	switch {
	case err == nil:
		if u.r.uplinkFailures.Recover(channel) {
			u.r.log.Info("uplink recovered", "channel", channel)
		}
		return
	case errors.Is(err, errPermanent):
		u.r.log.Warn("uplink item dropped", "channel", channel, "error", err.Error())
		u.r.metrics.uplinkFailures.Inc(channel)
		u.r.metrics.uplinkDropped.Inc(channel)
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
