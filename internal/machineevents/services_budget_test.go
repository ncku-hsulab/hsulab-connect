package machineevents

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestServicesChangedBudgetStillHolds: with the minute's 1000 services_changed used, the next one waits for the
// next minute (the gate says when), and then goes.
func TestServicesChangedBudgetStillHolds(t *testing.T) {
	st := storetest.Open(t)
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	clock := time.Now()
	d := NewDispatcher(st, notifybridge.NewBridge(srv.URL, "t"), slog.Default(), func() time.Time { return clock })
	d.windowStart = clock
	d.svcWindow = ServicesChangedPerMinute
	machine := uuid.New()
	if err := EnqueueServicesChanged(t.Context(), st.Queries(), machine, uuid.New(), 1, []ServiceState{{Name: "web"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 0 {
		t.Fatal("services_changed sent over its 1000 a minute budget")
	}
	if want := clock.Add(time.Minute); !d.Gate().Equal(want) {
		t.Fatalf("gate %v, want the next minute %v", d.Gate(), want)
	}
	clock = clock.Add(time.Minute)
	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 1 {
		t.Fatalf("sent %d in the next minute, want 1", sent.Load())
	}
}
