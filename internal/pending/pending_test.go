package pending_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestLifecycle walks the one state machine: create, decide once, cancel, expire, deny with undo, and settle.
func TestLifecycle(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	q := st.Queries()
	machine := storetest.SeedMachine(t, st, "m1")
	user, signer := uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Second)
	create := func(kind string, ttl time.Duration) uuid.UUID {
		t.Helper()
		row, err := pending.Create(ctx, q, pending.New{
			Kind: kind, UserID: user, MachineID: machine, Now: now, ExpiresAt: now.Add(ttl),
			Body: pending.AccountConfirmationBody{GrantID: "owner", Account: "alice"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if row.Status != pending.StatusPending {
			t.Fatalf("created %s", row.Status)
		}
		return row.ID
	}

	// Decided once; a second decision and a decision of another kind find nothing open.
	id := create(pending.KindAccountConfirmation, time.Minute)
	if _, err := pending.Decide(ctx, q, pending.KindAccessRequest, id, pending.StatusApproved, signer, nil, now); !errors.Is(err, pending.ErrNotPending) {
		t.Fatalf("a decision of another kind: %v", err)
	}
	row, err := pending.Decide(ctx, q, pending.KindAccountConfirmation, id, pending.StatusApproved, signer, nil, now)
	if err != nil || row.Status != pending.StatusApproved || row.DecidedByID.UUID != signer {
		t.Fatalf("approve: %+v %v", row, err)
	}
	if _, err := pending.Decide(ctx, q, pending.KindAccountConfirmation, id, pending.StatusDenied, signer, nil, now); !errors.Is(err, pending.ErrNotPending) {
		t.Fatalf("second decision: %v", err)
	}
	// Settle takes the outcome of an approved row once.
	if _, err := pending.Settle(ctx, q, pending.KindAccountConfirmation, id, pending.AccountConfirmationOutcome{Result: "created", At: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Settle(ctx, q, pending.KindAccountConfirmation, id, pending.AccountConfirmationOutcome{Result: "failed", At: now}); !errors.Is(err, pending.ErrNotPending) {
		t.Fatalf("second settle: %v", err)
	}
	got, err := pending.Get(ctx, q, pending.KindAccountConfirmation, id)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := pending.AccountConfirmationOf(got); err != nil || c.Status != "created" || c.Account != "alice" {
		t.Fatalf("confirmation view: %+v %v", c, err)
	}

	// An expired row cannot be decided, and the expiry job moves it to EXPIRED.
	late := create(pending.KindAccessRequest, time.Second)
	if _, err := pending.Decide(ctx, q, pending.KindAccessRequest, late, pending.StatusApproved, signer, nil, now.Add(time.Minute)); !errors.Is(err, pending.ErrNotPending) {
		t.Fatalf("decision after expiry: %v", err)
	}
	expired, err := pending.Expire(ctx, q, now.Add(time.Minute))
	if err != nil || len(expired) != 1 || expired[0].ID != late || expired[0].Status != pending.StatusExpired {
		t.Fatalf("expire: %+v %v", expired, err)
	}

	// Cancel.
	c := create(pending.KindAccessRequest, time.Hour)
	if row, err := pending.Decide(ctx, q, pending.KindAccessRequest, c, pending.StatusCancelled, user, nil, now); err != nil || row.Status != pending.StatusCancelled {
		t.Fatalf("cancel: %+v %v", row, err)
	}

	// Deny with undo: the undo restores PENDING inside the window, once; a later denial becomes final after its window.
	d := create(pending.KindAccessRequest, time.Hour)
	if _, err := pending.DenyWithUndo(ctx, q, pending.KindAccessRequest, d, signer, now, now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if row, err := pending.UndoDenial(ctx, q, pending.KindAccessRequest, d, signer, now.Add(5*time.Second)); err != nil || row.Status != pending.StatusPending {
		t.Fatalf("undo: %+v %v", row, err)
	}
	e := create(pending.KindAccessRequest, time.Hour)
	if _, err := pending.DenyWithUndo(ctx, q, pending.KindAccessRequest, e, signer, now, now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := pending.UndoDenial(ctx, q, pending.KindAccessRequest, e, signer, now.Add(11*time.Second)); !errors.Is(err, pending.ErrNotPending) {
		t.Fatalf("undo after the window: %v", err)
	}
	final, err := pending.FinalizeDenials(ctx, q, now.Add(11*time.Second))
	if err != nil || len(final) != 1 || final[0].ID != e {
		t.Fatalf("finalize: %+v %v", final, err)
	}

	// Decide refuses a state that is not a decision.
	if _, err := pending.Decide(ctx, q, pending.KindAccessRequest, d, pending.StatusExpired, signer, nil, now); err == nil {
		t.Fatal("EXPIRED is not a decision")
	}
}
