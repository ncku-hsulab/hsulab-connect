package notifybridge_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestDelayedEventWaitsAndUndoOnlyRemovesUnsent: a delayed event is not due before its time. An undo removes it
// while it is unsent. Once it was claimed for delivery (attempts > 0), the undo cannot remove it.
func TestDelayedEventWaitsAndUndoOnlyRemovesUnsent(t *testing.T) {
	st := storetest.Open(t)
	q := st.Queries()
	ctx := t.Context()
	recipient := uuid.New()
	later := time.Now().Add(time.Hour)
	ev := event("connect.access_decided:req-1:DENIED", recipient)
	if err := notifybridge.EnqueueAt(ctx, q, ev, later); err != nil {
		t.Fatal(err)
	}
	if n := countOutbox(t, st, "id = 'connect.access_decided:req-1:DENIED' AND next_attempt_at > now()"); n != 1 {
		t.Fatalf("delayed event not waiting: %d", n)
	}
	due, err := q.ListDueBridgeOutbox(ctx, db.ListDueBridgeOutboxParams{Channel: "notify", MaxRows: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range due {
		if row.ID == ev.ID {
			t.Fatal("a delayed event is due before its time")
		}
	}

	// Undo while unsent: removed.
	if n, err := q.DeleteUnsentBridgeOutbox(ctx, ev.ID); err != nil || n != 1 {
		t.Fatalf("undo of an unsent event: n=%d err=%v", n, err)
	}

	// Claimed for delivery (attempts > 0): an undo cannot remove it.
	ev2 := event("connect.access_decided:req-2:DENIED", recipient)
	if err := notifybridge.EnqueueAt(ctx, q, ev2, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, "UPDATE bridge_outbox SET attempts = 1 WHERE id = $1", ev2.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := q.DeleteUnsentBridgeOutbox(ctx, ev2.ID); err != nil || n != 0 {
		t.Fatalf("undo of a claimed event removed it: n=%d err=%v", n, err)
	}
}
