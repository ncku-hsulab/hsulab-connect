// Package notifybridge queues Portal notification events (P3) in a durable outbox and sends them
// in batches. Event IDs are idempotent: Portal dedupes them for 24 h, so a retry after a lost
// response never produces a second notification.
package notifybridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Topic names accepted by Portal (PROTOCOL.md section 6, P3).
const (
	TopicAccessRequest = "connect.access_request"
	TopicAccessDecided = "connect.access_decided"
	TopicAccessExpired = "connect.access_expiring"
	TopicGrantEnded    = "connect.grant_ended"
	TopicGrantAdded    = "connect.grant_added"
	// TopicChainCreated announces a new chain root (PROTOCOL.md 12.1, 2026-11-30).
	TopicChainCreated = "connect.chain_created"
	// TopicChainReset announces that a user's chain was reset: the old root is gone (PROTOCOL.md 12.1a, first run).
	// Portal must allow the topic before Connect sends it; see CONNECT_CHAIN_RESET_NOTIFY.
	TopicChainReset = "connect.chain_reset"
	// TopicSessionSigned tells the signer that a browser session key signed a document (PROTOCOL.md 12.3.5).
	TopicSessionSigned = "connect.session_signed"
	// TopicSigningRequest asks the person's other devices to sign for a browser that cannot (PROTOCOL.md 12.3.6).
	TopicSigningRequest = "connect.signing_request"
	// TopicAutomationSigned tells Portal that a chain key of an automation account signed an accepted upload
	// (PROTOCOL.md 6, P3, 2026-12-04). Portal audits each event and notifies administrators.
	TopicAutomationSigned = "connect.automation_signed"
	// TopicAuthorityOffered tells a person that a machine is offered to them (PROTOCOL.md 12.1b, handover). Portal must
	// allow the topic before Connect sends it; see CONNECT_AUTHORITY_NOTIFY.
	TopicAuthorityOffered = "connect.authority_offered"
	// TopicAuthorityDecided tells the proposer that the offered person accepted or declined (PROTOCOL.md 12.1b).
	TopicAuthorityDecided = "connect.authority_decided"
	// TopicMachineBecameLab tells the administrators that a machine is now a lab machine (PROTOCOL.md 12.1b).
	TopicMachineBecameLab = "connect.machine_became_lab"
	// TopicAdminKeyRevoked tells the roster administrators that a key of an administrator (now or before) was revoked and
	// the current roster does not list it yet. One event per key and recipient (the ID carries the key).
	TopicAdminKeyRevoked = "connect.admin_key_revoked"
	// TopicAdminRosterCosign tells the other roster administrators that a roster change waits for their signature.
	TopicAdminRosterCosign = "connect.admin_roster_cosign"
)

// Action is an action button attached to a push notification (D4).
type Action struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Token  string `json:"token"`
}

// Event is one notification for one recipient. Portal re-checks that the recipient is ACTIVE.
type Event struct {
	ID        string         `json:"id"`
	Topic     string         `json:"topic"`
	Recipient string         `json:"recipient"`
	Data      map[string]any `json:"data"`
	Actions   []Action       `json:"actions,omitempty"`
}

// EnqueueAt stores an event that the dispatcher must not send before at. The wait is in the outbox, not in a
// timer, so it survives a restart. Re-enqueueing the same ID is a no-op.
func EnqueueAt(ctx context.Context, q *db.Queries, ev Event, at time.Time) error {
	if ev.ID == "" || len(ev.ID) > 200 {
		return errors.New("notifybridge: event ID must be 1..200 characters")
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("notifybridge: encode event: %w", err)
	}
	return q.InsertDelayedBridgeOutbox(ctx, db.InsertDelayedBridgeOutboxParams{
		ID: ev.ID, Channel: "notify", Payload: raw, NextAttemptAt: pgtype.Timestamptz{Time: at, Valid: true},
	})
}

// Enqueue stores an event. Re-enqueueing the same ID is a no-op.
func Enqueue(ctx context.Context, q *db.Queries, ev Event) error {
	if ev.ID == "" || len(ev.ID) > 200 {
		return errors.New("notifybridge: event ID must be 1..200 characters")
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("notifybridge: encode event: %w", err)
	}
	return q.InsertBridgeOutbox(ctx, db.InsertBridgeOutboxParams{
		ID: ev.ID, Channel: "notify", Payload: raw,
	})
}

// EnqueueMachineEvent stores a P5 machine event with a fresh ID.
func EnqueueMachineEvent(ctx context.Context, q *db.Queries, machineID uuid.UUID, payload map[string]any, _ time.Time) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("notifybridge: encode machine event: %w", err)
	}
	return q.InsertBridgeOutbox(ctx, db.InsertBridgeOutboxParams{
		ID:        "machine:" + uuid.NewString(),
		Channel:   "machine_event",
		MachineID: uuid.NullUUID{UUID: machineID, Valid: true},
		Payload:   raw,
	})
}

// MachineName returns the machine's current name for a notification, or "" when it cannot be read
// (for example a removed machine). Portal treats machineName as optional, so the member is omitted.
func MachineName(ctx context.Context, q *db.Queries, id uuid.UUID) string {
	m, err := q.GetMachine(ctx, id)
	if err != nil {
		return ""
	}
	return m.Name
}

// Backoff returns the delay before retry number attempts (1-based): 5 s doubling, capped at 1 h.
func Backoff(attempts int32) time.Duration {
	d := 5 * time.Second
	for i := int32(1); i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	if d > time.Hour {
		d = time.Hour
	}
	return d
}
