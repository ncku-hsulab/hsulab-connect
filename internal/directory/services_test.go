package directory_test

import (
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRouteAttachQueuesAddressesAndGenerationRegressionResyncs: a route attached by a Portal snapshot queues one
// addresses_changed for its machine. An older generation from Portal (unknown to Connect) resyncs the services
// of every machine with an accepted policy.
func TestRouteAttachQueuesAddressesAndGenerationRegressionResyncs(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	p := newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)

	gpu := storetest.SeedMachine(t, st, "gpu4")
	if _, err := st.Pool().Exec(ctx, "INSERT INTO machine_services (id, machine_id, name, protocol, port, public_route) VALUES ($1, $2, 'jupyter', 'HTTP', 8888, true)", uuid.New(), gpu); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, "UPDATE machines SET addresses = '{10.70.50.9}', policy_version = 2, policy_envelope = '{}' WHERE id = $1", gpu); err != nil {
		t.Fatal(err)
	}
	routeID := uuid.New()
	route := map[string]any{
		"routeId": routeID.String(), "host": "gpu4.apps.example", "machineId": gpu.String(),
		"service": "jupyter", "mode": "AUTO", "lease": nil, "revision": 1,
	}
	base := snapshotInput{
		Users: []map[string]any{}, Roles: []map[string]any{}, RevokedSessions: []map[string]any{},
		MachineRoutes: []map[string]any{route},
	}

	// Generation 5: the route is new, so the machine gets one addresses_changed.
	p.serve(p.sign(t, 5, base))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = 'machine.addresses_changed'", gpu); n != 1 {
		t.Fatalf("addresses_changed after route attach: %d, want 1", n)
	}

	// Generation 6 with the same route: nothing attached, so no further addresses_changed.
	p.serve(p.sign(t, 6, base))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = 'machine.services_changed'", gpu); n != 0 {
		t.Fatalf("services resync without a generation regression: %d", n)
	}

	// Generation 2 (older than the stored 6): Portal no longer knows Connect's state. Every machine with an accepted
	// policy gets its full service set, so Portal can build from scratch.
	p.serve(p.sign(t, 2, base))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = 'machine.services_changed'", gpu); n != 1 {
		t.Fatalf("services_changed after a generation regression: %d, want 1", n)
	}
}
