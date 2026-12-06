// Package machineevents sends machine events to Portal (P5): machine.services_changed, machine.addresses_changed,
// machine.removed and service.removed. Events are durable in the outbox. The requests per minute are counted in two
// budgets: services_changed has 1000 per minute of its own (Portal's P5 budget for that event), and all other events
// share 60 per minute. The other events are coalesced to at most one per machine per 60 s and paced one per second.
// services_changed is full state and goes as soon as it is queued: it has no per-machine interval and no pace, and of
// several queued for one machine only the newest is sent (PROTOCOL.md 6.1, 2026-12-07).
package machineevents

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Limits from P5.
const (
	// PerMachineInterval is the coalescing interval of the events other than services_changed.
	PerMachineInterval = 60 * time.Second
	// PortalPerMinute is the budget of the events other than services_changed.
	PortalPerMinute = 60
	// ServicesChangedPerMinute is Portal's separate budget for machine.services_changed (P5, 2026-12-02).
	ServicesChangedPerMinute = 1000
	machinePath              = "/api/v1/connect-bridge/machine-events"
	credentialRetry          = 10 * time.Minute
	// sendPace is the time between two sends of the other events while more are due (one per Flush).
	sendPace = time.Second
	// dueRows is how many due rows one Flush reads.
	dueRows = 50
)

// Dispatcher sends due machine events.
type Dispatcher struct {
	st     *store.Store
	bridge *notifybridge.Bridge
	log    *slog.Logger
	now    func() time.Time

	lastByMachine map[string]time.Time
	windowStart   time.Time
	windowCount   int
	svcWindow     int
	// gate is when a due event the last Flush held back (pace, per-machine interval, budget) may go.
	gate time.Time
}

// NewDispatcher creates the sender. now may be nil.
func NewDispatcher(st *store.Store, bridge *notifybridge.Bridge, log *slog.Logger, now func() time.Time) *Dispatcher {
	if now == nil {
		now = time.Now
	}
	return &Dispatcher{st: st, bridge: bridge, log: log, now: now, lastByMachine: map[string]time.Time{}}
}

// Run sends events until ctx is done: at once when one is queued, then services_changed at once and the other
// events one per second while more are due, and when a held-back event may go.
func (d *Dispatcher) Run(ctx context.Context) {
	notifybridge.OutboxLoop{
		Store: d.st, Log: d.log, Channel: "machine_event", Poll: sendPace, Now: d.now,
		Flush: d.Flush, Gate: d.Gate,
	}.Run(ctx)
}

// Gate is when a due event the last Flush held back may go, or zero.
func (d *Dispatcher) Gate() time.Time { return d.gate }

// holdUntil keeps the earliest time a held-back event may go.
func (d *Dispatcher) holdUntil(at time.Time) {
	if d.gate.IsZero() || at.Before(d.gate) {
		d.gate = at
	}
}

// Flush sends at most one due event per call, respecting the limits. A services_changed that a newer queued copy for
// the same machine supersedes is marked done without being sent.
func (d *Dispatcher) Flush(ctx context.Context) error {
	now := d.now()
	d.gate = time.Time{}
	if now.Sub(d.windowStart) >= time.Minute {
		d.windowStart = now
		d.windowCount = 0
		d.svcWindow = 0
	}
	rows, err := d.st.Queries().ListDueBridgeOutbox(ctx, db.ListDueBridgeOutboxParams{Channel: "machine_event", MaxRows: dueRows})
	if err != nil {
		return err
	}
	heads := make([]eventHead, len(rows))
	newest := map[uuid.UUID]int{}
	for i, row := range rows {
		heads[i] = readHead(row.Payload)
		if heads[i].Type != TypeServicesChanged || !row.MachineID.Valid {
			continue
		}
		// Rows come in seq order, so a later row of the same version wins the tie.
		if j, ok := newest[row.MachineID.UUID]; !ok || heads[i].PolicyVersion >= heads[j].PolicyVersion {
			newest[row.MachineID.UUID] = i
		}
	}
	superseded := func(i int) bool {
		return heads[i].Type == TypeServicesChanged && rows[i].MachineID.Valid && newest[rows[i].MachineID.UUID] != i
	}
	// Rows without a machine, and full sets a newer one in this read replaces (two copies queued by concurrent
	// transactions), are done without a send.
	for i, row := range rows {
		if !row.MachineID.Valid || superseded(i) {
			if _, err := d.st.Queries().MarkBridgeOutboxDone(ctx, row.ID); err != nil {
				return err
			}
		}
	}
	for i, row := range rows {
		if !row.MachineID.Valid || superseded(i) {
			continue
		}
		services := heads[i].Type == TypeServicesChanged
		key := row.MachineID.UUID.String()
		if !services {
			if last, ok := d.lastByMachine[key]; ok && now.Sub(last) < PerMachineInterval {
				d.holdUntil(last.Add(PerMachineInterval))
				continue
			}
		}
		if !d.admit(services) {
			d.holdUntil(d.windowStart.Add(time.Minute))
			continue
		}
		if services {
			// More may be due (a resync queues every machine): the next Flush follows at once, the budget bounds it.
			if i < len(rows)-1 || len(rows) == dueRows {
				d.holdUntil(now)
			}
		} else {
			d.lastByMachine[key] = now
			// More may be due: the next one goes a second later.
			d.holdUntil(now.Add(sendPace))
		}
		return d.send(ctx, row)
	}
	return nil
}

// admit takes one request from the budget of the row's event type. services_changed and the other events have
// separate budgets; a row over its budget waits for the next minute and does not block the other budget.
func (d *Dispatcher) admit(services bool) bool {
	if services {
		if d.svcWindow >= ServicesChangedPerMinute {
			return false
		}
		d.svcWindow++
		return true
	}
	if d.windowCount >= PortalPerMinute {
		return false
	}
	d.windowCount++
	return true
}

// eventHead is the part of an outbox payload the sender reads: the type, and the policy version of services_changed.
type eventHead struct {
	Type          string `json:"type"`
	PolicyVersion int64  `json:"policyVersion"`
}

// readHead reads the head of an outbox payload; the zero head when it cannot be read.
func readHead(payload []byte) eventHead {
	var head eventHead
	if json.Unmarshal(payload, &head) != nil {
		return eventHead{}
	}
	return head
}

// send posts one event. Portal answers one event per request (P5):
//
//	200 applied; 400 malformed, dropped; 422 rejected by the route rules, dropped (nothing changed);
//	501 route changes not wired in Portal yet, retried later; 429 wait Retry-After;
//	401/403 credential problem, retried after a long pause; anything else retried with backoff.
func (d *Dispatcher) send(ctx context.Context, row db.BridgeOutbox) error {
	resp, err := d.bridge.Post(ctx, machinePath, row.Payload)
	q := d.st.Queries()
	if err != nil {
		return d.retry(ctx, row, "transport error", 0)
	}
	switch resp.Status {
	case http.StatusOK, http.StatusAccepted:
		// 200 applied ({"routes":n}), or 200 {"ignored":"stale"}: an older version than Portal stores. Both count
		// as delivered; resending the same version is applied, which is what makes resync work.
		_, err := q.MarkBridgeOutboxDone(ctx, row.ID)
		return err
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		var problem struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(resp.Body, &problem)
		if resp.Status == http.StatusBadRequest {
			// 400 invalid_request is a bug on this side (the body does not match P5). It is logged loudly and
			// dropped, not retried: a retry would fail the same way.
			d.log.Error("machine event is invalid for portal (bug), dropped", "code", "invalid_request",
				"status", resp.Status, "error", problem.Error, "portal_code", problem.Code)
		} else {
			d.log.Warn("machine event rejected by portal, dropped", "status", resp.Status, "error", problem.Error, "code", problem.Code)
		}
		_, err := q.MarkBridgeOutboxDone(ctx, row.ID)
		return err
	case http.StatusNotImplemented:
		// Portal has not landed the route mutations yet (G1). Keep the event queued.
		return d.retry(ctx, row, "portal 501", 60*time.Second)
	case http.StatusUnauthorized, http.StatusForbidden:
		d.log.Error("machine event credential rejected by portal", "code", "credential_rejected")
		return d.retry(ctx, row, "credential rejected", credentialRetry)
	case http.StatusTooManyRequests:
		return d.retry(ctx, row, "rate limited", resp.RetryAfter)
	default:
		return d.retry(ctx, row, "status "+statusCode(resp.Status), 0)
	}
}

func (d *Dispatcher) retry(ctx context.Context, row db.BridgeOutbox, reason string, minDelay time.Duration) error {
	delay := notifybridge.Backoff(row.Attempts + 1)
	if minDelay > delay {
		delay = minDelay
	}
	_, err := d.st.Queries().MarkBridgeOutboxRetry(ctx, db.MarkBridgeOutboxRetryParams{
		ID:            row.ID,
		NextAttemptAt: pgTimestamp(d.now().Add(delay)),
		LastError:     pgString(reason),
	})
	return err
}
