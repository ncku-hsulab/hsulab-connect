// Package pending is the one pending-decision model (PROTOCOL.md 12.16). Access requests, signing requests, device-link
// requests and account confirmations are rows of pending_decisions with one lifecycle:
//
//	Create  -> PENDING
//	Decide  PENDING -> APPROVED | DENIED | withdrawn   (once, before the row expires)
//	Expire  PENDING -> EXPIRED                          (the expiry job)
//
// A denial may open an undo window (UndoDenial puts the row back to PENDING), and an approved row that is carried out
// later takes its outcome once (Settle). What a kind asks for is its body and what its decision produced is its outcome;
// the typed views of each kind are in this package. Who may decide, and how a decision is verified, stays with each kind's
// API handler.
package pending

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The kinds.
const (
	KindAccessRequest       = "access_request"
	KindSigningRequest      = "signing_request"
	KindDeviceLink          = "device_link"
	KindAccountConfirmation = "account_confirmation"
)

// The states.
const (
	StatusPending   = "PENDING"
	StatusApproved  = "APPROVED"
	StatusDenied    = "DENIED"
	StatusExpired   = "EXPIRED"
	StatusCancelled = "CANCELLED" //nolint:misspell // stored enum value
)

// ErrNotPending is returned by Decide, Settle and UndoDenial when the row is not in the state the step needs (already
// decided, expired, or outside the undo window).
var ErrNotPending = errors.New("pending: the decision is not open")

// New is a decision to create.
type New struct {
	ID        uuid.UUID // zero: a new random ID
	Kind      string
	UserID    uuid.UUID
	MachineID uuid.UUID // zero: none
	Code      string    // device links only
	Body      any
	Now       time.Time
	ExpiresAt time.Time
}

// Create stores a new PENDING decision.
func Create(ctx context.Context, q *db.Queries, n New) (db.PendingDecision, error) {
	body, err := json.Marshal(n.Body)
	if err != nil {
		return db.PendingDecision{}, fmt.Errorf("pending: encode body: %w", err)
	}
	if n.ID == uuid.Nil {
		n.ID = uuid.New()
	}
	row, err := q.InsertPendingDecision(ctx, db.InsertPendingDecisionParams{
		ID:        n.ID,
		Kind:      n.Kind,
		UserID:    n.UserID,
		MachineID: uuid.NullUUID{UUID: n.MachineID, Valid: n.MachineID != uuid.Nil},
		Code:      pgtype.Text{String: n.Code, Valid: n.Code != ""},
		Body:      body,
		CreatedAt: ts(n.Now),
		ExpiresAt: ts(n.ExpiresAt),
	})
	if err == nil {
		count(row.Kind, "created")
	}
	return row, err
}

// count records one transition for metrics. A transaction that rolls back afterwards still counts it.
func count(kind, transition string) {
	apimetrics.PendingDecisions.Inc(kindLabel(kind), transition)
}

func kindLabel(kind string) string {
	return promtext.OneOf(kind, KindAccessRequest, KindSigningRequest, KindDeviceLink, KindAccountConfirmation)
}

// Get reads one decision of a kind. pgx.ErrNoRows when there is none.
func Get(ctx context.Context, q *db.Queries, kind string, id uuid.UUID) (db.PendingDecision, error) {
	return q.GetPendingDecision(ctx, db.GetPendingDecisionParams{Kind: kind, ID: id})
}

// Decide makes the one decision of a PENDING row before it expires: approved, denied or withdrawn by the requester, with the outcome
// (nil for none). ErrNotPending when the row already moved on or expired.
func Decide(ctx context.Context, q *db.Queries, kind string, id uuid.UUID, status string, by uuid.UUID, outcome any, now time.Time) (db.PendingDecision, error) {
	if status != StatusApproved && status != StatusDenied && status != StatusCancelled {
		return db.PendingDecision{}, fmt.Errorf("pending: %q is not a decision", status)
	}
	out, err := encodeOutcome(outcome)
	if err != nil {
		return db.PendingDecision{}, err
	}
	row, err := q.DecidePendingDecision(ctx, db.DecidePendingDecisionParams{
		Kind: kind, ID: id, Status: status, DecidedByID: uuid.NullUUID{UUID: by, Valid: by != uuid.Nil},
		Outcome: out, Now: ts(now),
	})
	if err == nil {
		count(kind, strings.ToLower(status))
	}
	return row, notPending(err)
}

// DenyWithUndo denies a PENDING row and opens its undo window until undoUntil.
func DenyWithUndo(ctx context.Context, q *db.Queries, kind string, id, by uuid.UUID, now, undoUntil time.Time) (db.PendingDecision, error) {
	if _, err := Decide(ctx, q, kind, id, StatusDenied, by, nil, now); err != nil {
		return db.PendingDecision{}, err
	}
	row, err := q.OpenUndoWindow(ctx, db.OpenUndoWindowParams{Kind: kind, ID: id, UndoUntil: ts(undoUntil)})
	return row, notPending(err)
}

// UndoDenial takes a denial back inside its window: the row is PENDING again with its own expiry.
func UndoDenial(ctx context.Context, q *db.Queries, kind string, id, by uuid.UUID, now time.Time) (db.PendingDecision, error) {
	row, err := q.UndoDenial(ctx, db.UndoDenialParams{
		Kind: kind, ID: id, UndoneByID: uuid.NullUUID{UUID: by, Valid: true}, Now: ts(now),
	})
	if err == nil {
		count(kind, "undone")
	}
	return row, notPending(err)
}

// FinalizeDenials makes final every denial whose undo window ended without an undo, and returns them.
func FinalizeDenials(ctx context.Context, q *db.Queries, now time.Time) ([]db.PendingDecision, error) {
	return q.FinalizeDenials(ctx, ts(now))
}

// Settle records the outcome of an approved decision that is carried out later. ErrNotPending when the row is not
// approved or already has one.
func Settle(ctx context.Context, q *db.Queries, kind string, id uuid.UUID, outcome any) (db.PendingDecision, error) {
	out, err := encodeOutcome(outcome)
	if err != nil {
		return db.PendingDecision{}, err
	}
	row, err := q.SettlePendingDecision(ctx, db.SettlePendingDecisionParams{Kind: kind, ID: id, Outcome: out})
	return row, notPending(err)
}

// Expire moves every PENDING row past its time to EXPIRED and returns them.
func Expire(ctx context.Context, q *db.Queries, now time.Time) ([]db.PendingDecision, error) {
	rows, err := q.ExpirePendingDecisions(ctx, ts(now))
	for _, row := range rows {
		count(row.Kind, "expired")
	}
	return rows, err
}

// CountOpen counts one person's open rows of a kind. The caller holds LockOpen when it limits them.
func CountOpen(ctx context.Context, q *db.Queries, kind string, user uuid.UUID, now time.Time) (int, error) {
	n, err := q.CountOpenPendingDecisions(ctx, db.CountOpenPendingDecisionsParams{Kind: kind, UserID: user, Now: ts(now)})
	return int(n), err
}

// LockOpen serializes the open rows of one person and kind until the transaction ends.
func LockOpen(ctx context.Context, q *db.Queries, kind string, user uuid.UUID) error {
	return q.LockPendingDecisionsOf(ctx, db.LockPendingDecisionsOfParams{Kind: kind, UserID: user.String()})
}

func encodeOutcome(outcome any) ([]byte, error) {
	if outcome == nil {
		return nil, nil
	}
	b, err := json.Marshal(outcome)
	if err != nil {
		return nil, fmt.Errorf("pending: encode outcome: %w", err)
	}
	return b, nil
}

func notPending(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotPending
	}
	return err
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}

// decode reads a stored body or outcome. Both are written by this package only, so a failure is a programming error.
func decode(raw []byte, out any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("pending: decode stored document: %w", err)
	}
	return nil
}
