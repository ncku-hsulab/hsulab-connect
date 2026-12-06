package machineevents_test

import (
	"context"
	"encoding/json"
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
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// eventPortal records the P5 events it receives and answers 200.
type eventPortal struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []map[string]any
	at  []time.Time
}

func newEventPortal(t *testing.T) *eventPortal {
	t.Helper()
	p := &eventPortal{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev map[string]any
		_ = json.Unmarshal(raw, &ev)
		p.mu.Lock()
		p.got = append(p.got, ev)
		p.at = append(p.at, time.Now())
		p.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *eventPortal) events() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]any(nil), p.got...)
}

// versionOf is the policyVersion of a received services_changed.
func versionOf(ev map[string]any) int64 {
	v, _ := ev["policyVersion"].(float64)
	return int64(v)
}

// serviceNames lists the names of a received services_changed.
func serviceNames(ev map[string]any) []string {
	items, _ := ev["services"].([]any)
	out := []string{}
	for _, it := range items {
		m, _ := it.(map[string]any)
		name, _ := m["name"].(string)
		out = append(out, name)
	}
	return out
}

func enqueueServices(t *testing.T, st *store.Store, machine uuid.UUID, version int64, names ...string) {
	t.Helper()
	svcs := make([]machineevents.ServiceState, 0, len(names))
	for _, n := range names {
		svcs = append(svcs, machineevents.ServiceState{Name: n, PublicRoute: true})
	}
	if err := machineevents.EnqueueServicesChanged(t.Context(), st.Queries(), machine, uuid.New(), version, svcs); err != nil {
		t.Fatal(err)
	}
}

// TestServicesChangedGoesAtOnce: expose, Ctrl-C, expose again within a second. Every services_changed is sent by the
// Flush that follows its queueing, with no per-machine interval, even right after another event of the machine was
// sent; the last one Portal receives is the final set. The other events keep their 60 s interval.
func TestServicesChangedGoesAtOnce(t *testing.T) {
	st := storetest.Open(t)
	portal := newEventPortal(t)
	machine := uuid.New()
	clock := time.Now()
	d := machineevents.NewDispatcher(st, notifybridge.NewBridge(portal.srv.URL, "t"), slog.Default(), func() time.Time { return clock })
	ctx := context.Background()

	// Another event of the machine was just sent: it starts the machine's 60 s interval for the other events.
	if err := notifybridge.EnqueueMachineEvent(ctx, st.Queries(), machine,
		map[string]any{"type": machineevents.TypeAddressesChanged, "machineId": machine.String(), "services": []any{}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := d.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		version int64
		names   []string
	}{{2, []string{"web"}}, {3, nil}, {4, []string{"web"}}}
	for i, step := range steps {
		clock = clock.Add(300 * time.Millisecond)
		enqueueServices(t, st, machine, step.version, step.names...)
		if err := d.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		got := portal.events()
		if len(got) != i+2 {
			t.Fatalf("step %d: %d events sent, want %d (services_changed held back)", i, len(got), i+2)
		}
		if last := got[len(got)-1]; versionOf(last) != step.version {
			t.Fatalf("step %d: sent version %d, want %d", i, versionOf(last), step.version)
		}
		// Nothing else is due, so the sender waits for the next wake, not a pace or interval.
		if !d.Gate().IsZero() {
			t.Fatalf("step %d: gate %v after the last due event, want none", i, d.Gate())
		}
	}
	final := portal.events()[3]
	if names := serviceNames(final); len(names) != 1 || names[0] != "web" {
		t.Fatalf("final set %v, want [web]", names)
	}

	// The other events still wait for the machine's interval.
	if err := notifybridge.EnqueueMachineEvent(ctx, st.Queries(), machine,
		map[string]any{"type": machineevents.TypeAddressesChanged, "machineId": machine.String(), "services": []any{}}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := d.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(portal.events()); n != 4 {
		t.Fatalf("addresses_changed sent within 60 s of the last one (%d events)", n)
	}
}

// TestServicesChangedKeepsTheNewest: queued copies for one machine collapse to the newest policy version. A resync that
// read an older set does not replace a newer pending one, and two copies left by concurrent transactions are sent once,
// newest only.
func TestServicesChangedKeepsTheNewest(t *testing.T) {
	st := storetest.Open(t)
	machine := uuid.New()

	enqueueServices(t, st, machine, 5, "a")
	enqueueServices(t, st, machine, 6, "a", "b")
	pending := pendingEvents(t, st, machine, machineevents.TypeServicesChanged)
	if len(pending) != 1 || pending[0]["policyVersion"] != float64(6) {
		t.Fatalf("pending %v, want only version 6", pending)
	}
	// A resync that read version 5 before the upload of 6 committed.
	enqueueServices(t, st, machine, 5, "a")
	pending = pendingEvents(t, st, machine, machineevents.TypeServicesChanged)
	if len(pending) != 1 || pending[0]["policyVersion"] != float64(6) {
		t.Fatalf("an older resync replaced the newer pending set: %v", pending)
	}
	// The same version again (resync) replaces it, so Portal can rebuild from it.
	enqueueServices(t, st, machine, 6, "a", "b")
	if pending = pendingEvents(t, st, machine, machineevents.TypeServicesChanged); len(pending) != 1 {
		t.Fatalf("pending %d copies of the same version, want 1", len(pending))
	}

	// Two concurrent transactions can each insert before seeing the other: the newer one goes, in either seq order.
	other := uuid.New()
	for _, v := range []int64{8, 7} {
		if err := notifybridge.EnqueueMachineEvent(t.Context(), st.Queries(), other,
			machineevents.ServicesChangedPayload(other, uuid.New(), v, nil), time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	portal := newEventPortal(t)
	d := machineevents.NewDispatcher(st, notifybridge.NewBridge(portal.srv.URL, "t"), slog.Default(), nil)
	for range 4 {
		if err := d.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	sent := map[string][]int64{}
	for _, ev := range portal.events() {
		id, _ := ev["machineId"].(string)
		sent[id] = append(sent[id], versionOf(ev))
	}
	if got := sent[other.String()]; len(got) != 1 || got[0] != 8 {
		t.Fatalf("concurrent copies sent %v, want only [8]", got)
	}
	if got := sent[machine.String()]; len(got) != 1 || got[0] != 6 {
		t.Fatalf("machine sent %v, want only [6]", got)
	}
	if left := pendingEvents(t, st, other, machineevents.TypeServicesChanged); len(left) != 0 {
		t.Fatalf("superseded copy left pending: %v", left)
	}
}

// TestServicesChangedLatency runs the real sender loop with the wake listener: add, remove, add, each queued as soon
// as the previous one arrived. Every one reaches Portal well under a second after it is queued.
func TestServicesChangedLatency(t *testing.T) {
	st := storetest.Open(t)
	portal := newEventPortal(t)
	d := machineevents.NewDispatcher(st, notifybridge.NewBridge(portal.srv.URL, "t"), slog.Default(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	listened, ran := make(chan struct{}), make(chan struct{})
	go func() { st.Listen(ctx, slog.Default()); close(listened) }()
	t.Cleanup(func() { cancel(); <-listened; <-ran })
	deadline := time.Now().Add(5 * time.Second)
	for !st.Listening() {
		if time.Now().After(deadline) {
			close(ran)
			t.Fatal("the wake listener did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	go func() { d.Run(ctx); close(ran) }()
	time.Sleep(100 * time.Millisecond) // The first read found nothing; the loop now waits for a wake.

	machine := uuid.New()
	var worst time.Duration
	for i, names := range [][]string{{"web"}, nil, {"web"}} {
		queued := time.Now()
		enqueueServices(t, st, machine, int64(i+1), names...)
		for len(portal.events()) < i+1 {
			if time.Since(queued) > 2*time.Second {
				t.Fatalf("event %d not sent within 2 s", i+1)
			}
			time.Sleep(2 * time.Millisecond)
		}
		portal.mu.Lock()
		took := portal.at[i].Sub(queued)
		portal.mu.Unlock()
		worst = max(worst, took)
		t.Logf("services_changed v%d sent %v after it was queued", i+1, took)
	}
	if worst > 500*time.Millisecond {
		t.Fatalf("slowest services_changed took %v, want well under a second", worst)
	}
}
