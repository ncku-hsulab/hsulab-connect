package notifybridge_test

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// runListening starts the wake listener and the dispatcher's loop, and returns once notifications are trusted, so
// the loop waits OutboxFallback (30 s) between reads: anything sent sooner was woken, not polled.
func runListening(t *testing.T, st *store.Store, d *notifybridge.Dispatcher) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	listened := make(chan struct{})
	ran := make(chan struct{})
	go func() { st.Listen(ctx, slog.Default()); close(listened) }()
	// Registered first: the store's own cleanup closes the pool, which waits for these connections.
	t.Cleanup(func() {
		cancel()
		<-listened
		<-ran
	})
	deadline := time.Now().Add(5 * time.Second)
	for !st.Listening() {
		if time.Now().After(deadline) {
			close(ran)
			t.Fatal("the wake listener did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	go func() { d.Run(ctx); close(ran) }()
}

func waitBatches(t *testing.T, fp *fakePortal, n int, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for len(fp.batches()) < n {
		if time.Since(start) > within {
			t.Fatalf("%d batches after %v, want %d", len(fp.batches()), within, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(start)
}

// TestQueuedEventWakesTheSender: a queued event is sent within moments by the notification its insert raises.
func TestQueuedEventWakesTheSender(t *testing.T) {
	st := storetest.Open(t)
	fp := newFakePortal(t, http.StatusOK)
	d := notifybridge.NewDispatcher(st, notifybridge.NewBridge(fp.srv.URL, "bridge-test-token"), slog.Default(), nil)
	runListening(t, st, d)
	time.Sleep(100 * time.Millisecond) // The first read found nothing; the loop now waits for a wake.
	if err := notifybridge.Enqueue(t.Context(), st.Queries(), event("woken-"+uuid.NewString(), uuid.New())); err != nil {
		t.Fatal(err)
	}
	took := waitBatches(t, fp, 1, 2*time.Second)
	t.Logf("sent %v after the insert", took)
}

// TestDelayedEventIsSentWhenDue: an event held back (the deny undo window) is sent when it comes due, by a timer
// set from the queue, not at the next safety read.
func TestDelayedEventIsSentWhenDue(t *testing.T) {
	st := storetest.Open(t)
	fp := newFakePortal(t, http.StatusOK)
	d := notifybridge.NewDispatcher(st, notifybridge.NewBridge(fp.srv.URL, "bridge-test-token"), slog.Default(), nil)
	due := time.Now().Add(700 * time.Millisecond)
	if err := notifybridge.EnqueueAt(t.Context(), st.Queries(), event("later-"+uuid.NewString(), uuid.New()), due); err != nil {
		t.Fatal(err)
	}
	runListening(t, st, d)
	waitBatches(t, fp, 1, 3*time.Second)
	if time.Now().Before(due) {
		t.Fatal("a delayed event went out before its time")
	}
}
