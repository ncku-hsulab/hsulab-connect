package machineevents_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMachineEventsStatusHandling: 200 completes, 422 is dropped (no changes on Portal), 501 stays queued.
func TestMachineEventsStatusHandling(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		pending  bool
		wantSent bool
	}{
		{"accepted", http.StatusAccepted, false, true},
		{"rejected by portal", http.StatusUnprocessableEntity, false, true},
		{"route mutations not landed (501)", http.StatusNotImplemented, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := storetest.Open(t)
			machine := uuid.New()
			var mu sync.Mutex
			sent := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				mu.Lock()
				sent++
				mu.Unlock()
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			if err := notifybridge.EnqueueMachineEvent(t.Context(), st.Queries(), machine,
				map[string]any{"type": "machine.removed", "machineId": machine.String()}, time.Now()); err != nil {
				t.Fatal(err)
			}
			d := machineevents.NewDispatcher(st, notifybridge.NewBridge(srv.URL, "t"), slog.Default(), nil)
			if err := d.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if sent != 1 {
				t.Fatalf("sent %d", sent)
			}
			var pending int
			if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM bridge_outbox WHERE done_at IS NULL").Scan(&pending); err != nil {
				t.Fatal(err)
			}
			if (pending == 1) != tc.pending {
				t.Fatalf("pending %d, want pending=%v", pending, tc.pending)
			}
		})
	}
}

// TestMachineEventsCoalescePerMachine: at most one event per machine per 60 s.
func TestMachineEventsCoalescePerMachine(t *testing.T) {
	st := storetest.Open(t)
	machine := uuid.New()
	var mu sync.Mutex
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	for i := 0; i < 2; i++ {
		if err := notifybridge.EnqueueMachineEvent(t.Context(), st.Queries(), machine,
			map[string]any{"type": "machine.addresses_changed", "machineId": machine.String()}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	clock := time.Now()
	d := machineevents.NewDispatcher(st, notifybridge.NewBridge(srv.URL, "t"), slog.Default(), func() time.Time { return clock })
	_ = d.Flush(context.Background())
	if want := clock.Add(time.Second); !d.Gate().Equal(want) {
		t.Fatalf("after a send the next goes a second later: gate %v, want %v", d.Gate(), want)
	}
	first := clock
	clock = clock.Add(30 * time.Second)
	_ = d.Flush(context.Background())
	mu.Lock()
	if sent != 1 {
		t.Fatalf("sent %d within 60 s, want 1", sent)
	}
	mu.Unlock()
	// The held-back event wakes the sender when its machine's interval ends, not at a poll.
	if want := first.Add(machineevents.PerMachineInterval); !d.Gate().Equal(want) {
		t.Fatalf("gate %v, want the end of the per-machine interval %v", d.Gate(), want)
	}
	clock = clock.Add(31 * time.Second)
	_ = d.Flush(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if sent != 2 {
		t.Fatalf("sent %d after 60 s, want 2", sent)
	}
}
