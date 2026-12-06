package store_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func closedWithin(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// TestWakeOnFeedAndOutboxInserts: rows written outside any InTx (as by another replica) wake their readers through
// NOTIFY; a listener that stops wakes everyone and stops claiming to listen.
func TestWakeOnFeedAndOutboxInserts(t *testing.T) {
	st := storetest.Open(t)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { st.Listen(ctx, slog.Default()); close(stopped) }()
	// Before the store's own cleanup: closing the pool waits for the listener's connection.
	t.Cleanup(func() { cancel(); <-stopped })
	deadline := time.Now().Add(5 * time.Second)
	for !st.Listening() {
		if time.Now().After(deadline) {
			t.Fatal("the wake listener did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	feed := st.Wake(store.TopicFeed)
	if _, err := store.AppendFeed(t.Context(), st.Queries(), "grant_notice", nil, map[string]any{"n": 1}); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(feed, 2*time.Second) {
		t.Fatal("a feed row did not wake the feed")
	}

	outbox := st.Wake(store.TopicOutbox + "notify")
	if err := st.Queries().InsertBridgeOutbox(t.Context(), db.InsertBridgeOutboxParams{
		ID: "wake-test", Channel: "notify", Payload: []byte(`{"topic":"test"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(outbox, 2*time.Second) {
		t.Fatal("an outbox row did not wake its channel")
	}

	next, err := st.Queries().NextBridgeOutboxDue(t.Context(), "notify")
	if err != nil || next.Valid {
		t.Fatalf("a due row is not a future due time: %v %v", next, err)
	}
	later := time.Now().Add(time.Hour)
	if _, err := st.Pool().Exec(t.Context(), "UPDATE bridge_outbox SET next_attempt_at = $1 WHERE id = 'wake-test'", later); err != nil {
		t.Fatal(err)
	}
	next, err = st.Queries().NextBridgeOutboxDue(t.Context(), "notify")
	if err != nil || !next.Valid || next.Time.Sub(later).Abs() > time.Millisecond {
		t.Fatalf("next due %v (%v), want %v", next, err, later)
	}

	waiting := st.Wake("anything")
	cancel()
	<-stopped
	if st.Listening() {
		t.Fatal("still listening after the listener stopped")
	}
	if !closedWithin(waiting, time.Second) {
		t.Fatal("a stopped listener did not wake its readers")
	}
}
