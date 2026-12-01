package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// pendingServicesEvents returns the undelivered services_changed payloads of a machine.
func pendingServicesEvents(t *testing.T, f *fixture, machineID string) []map[string]any {
	t.Helper()
	rows, err := f.st.Pool().Query(context.Background(),
		"SELECT payload FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = 'machine.services_changed'",
		machineID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var p map[string]any
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// TestServicesChangedOnAcceptedPolicyChange: a newly accepted policy that changes the service set or a publicRoute
// flag queues the full set (policyVersion and services, sorted). An accepted policy that changes neither queues nothing.
func TestServicesChangedOnAcceptedPolicyChange(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu3", "PERSONAL")
	// The genesis carries "jupyter" with publicRoute true (harness); nothing is pending before a policy change.
	if n := len(pendingServicesEvents(t, f, gpu.String())); n != 0 {
		t.Fatalf("pending before any change: %d", n)
	}

	// Flip publicRoute: a change of the flag is a change of the set Portal must know.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: false}}
	}), http.StatusCreated, "flip publicRoute")
	events := pendingServicesEvents(t, f, gpu.String())
	if len(events) != 1 {
		t.Fatalf("services events after a flag change: %d", len(events))
	}
	ev := events[0]
	if ev["machineId"] != gpu.String() || ev["policyVersion"] != float64(2) {
		t.Fatalf("header %v", ev)
	}
	services := ev["services"].([]any)
	if len(services) != 1 || services[0].(map[string]any)["name"] != "jupyter" || services[0].(map[string]any)["publicRoute"] != false {
		t.Fatalf("services %v", services)
	}

	// The same set and flags again: no change, so no new event (the pending one still says version 2).
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: false}}
	}), http.StatusCreated, "same services")
	events = pendingServicesEvents(t, f, gpu.String())
	if len(events) != 1 || events[0]["policyVersion"] != float64(2) {
		t.Fatalf("unchanged services must not queue an event: %v", events)
	}

	// A new service is a change of the set: the newer event replaces the pending one.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = []policy.Service{
			{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: false},
			{Name: "ssh", Protocol: "TCP", Port: 22, PublicRoute: false},
		}
	}), http.StatusCreated, "add a service")
	events = pendingServicesEvents(t, f, gpu.String())
	if len(events) != 1 || events[0]["policyVersion"] != float64(4) {
		t.Fatalf("after adding a service: %v", events)
	}
	if n := len(events[0]["services"].([]any)); n != 2 {
		t.Fatalf("full set has %d services, want 2", n)
	}
}

// manyServices builds n valid, distinct services.
func manyServices(n int) []policy.Service {
	out := make([]policy.Service, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, policy.Service{Name: fmt.Sprintf("svc-%02d", i), Protocol: "TCP", Port: 1000 + i})
	}
	return out
}

// TestTooManyServicesRejectedAtUpload: 64 services are accepted; 65 are refused at upload with 422 too_many_services
// and nothing is stored.
func TestTooManyServicesRejectedAtUpload(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu6", "PERSONAL")
	before, _, _ := f.draftOf("owner", gpu)
	expectProblem(t, f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = manyServices(65)
	}), http.StatusUnprocessableEntity, "too_many_services")
	if after, _, _ := f.draftOf("owner", gpu); after != before {
		t.Fatalf("a refused policy changed the machine: next version %d, was %d", after, before)
	}
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = manyServices(64)
	}), http.StatusCreated, "64 services")
}

// TestHealthzIsUnauthenticatedAndUncached: GET /healthz answers 200 {"ok":true} with no-store and needs no token.
func TestHealthzIsUnauthenticatedAndUncached(t *testing.T) {
	f := newFixture(t)
	r := f.call("GET", "/healthz", "", nil)
	f.expect(r, http.StatusOK, "healthz")
	if string(r.body) != `{"ok":true}` && string(r.body) != "{\"ok\":true}\n" {
		t.Fatalf("body %q", r.body)
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

// TestPortChangeReannouncesRoutes: a policy that changes a service port queues a route_attach with the new port for each
// route of that service, so no route keeps the old port (PROTOCOL.md 8.5, D). An unchanged port queues nothing.
func TestPortChangeReannouncesRoutes(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu7", "PERSONAL")
	routeID := uuid.New()
	if err := f.st.Queries().UpsertMachineRoute(t.Context(), db.UpsertMachineRouteParams{
		RouteID: routeID, MachineID: gpu, Host: "gpu7.apps.hsulab.test", Service: "jupyter", Mode: "AUTO",
		Lease: pgtype.Text{}, Revision: 1,
	}); err != nil {
		t.Fatal(err)
	}
	countAttach := func(port int) int {
		var n int
		if err := f.st.Pool().QueryRow(t.Context(),
			"SELECT count(*) FROM feed_items WHERE kind = 'route_attach' AND machine_id = $1 AND payload->>'routeId' = $2 AND (payload->>'port')::int = $3",
			gpu, routeID.String(), port).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Same port (8888 in the genesis harness): no re-announce.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: true}}
	}), http.StatusCreated, "same port")
	if n := countAttach(8888); n != 0 {
		t.Fatalf("unchanged port re-announced %d times", n)
	}
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policy.MachinePolicy) {
		p.Services = []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 9999, PublicRoute: true}}
	}), http.StatusCreated, "port change")
	if n := countAttach(9999); n != 1 {
		t.Fatalf("route_attach with the new port: %d, want 1", n)
	}
}
