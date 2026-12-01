package machineevents_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// pendingEvents returns the undelivered P5 payloads of one type for a machine.
func pendingEvents(t *testing.T, st *store.Store, machine uuid.UUID, eventType string) []map[string]any {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		"SELECT payload FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = $2",
		machine, eventType)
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

// acceptedPolicy marks a machine as having an accepted policy at version with the given services.
func acceptedPolicy(t *testing.T, st *store.Store, machine uuid.UUID, version int64, services ...[]any) {
	t.Helper()
	ctx := context.Background()
	if _, err := st.Pool().Exec(ctx, "UPDATE machines SET policy_version = $2, policy_envelope = $3 WHERE id = $1",
		machine, version, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, "DELETE FROM machine_services WHERE machine_id = $1", machine); err != nil {
		t.Fatal(err)
	}
	for _, s := range services {
		if _, err := st.Pool().Exec(ctx,
			"INSERT INTO machine_services (id, machine_id, name, protocol, port, public_route) VALUES ($1, $2, $3, $4, $5, $6)",
			uuid.New(), machine, s[0], s[1], s[2].(int), s[3]); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDirectCandidate: the first usable address with the service port; loopback and unspecified addresses
// are skipped; IPv6 is bracketed; a port outside 1..65535 has no candidate.
func TestDirectCandidate(t *testing.T) {
	cases := []struct {
		name  string
		addrs []string
		port  int32
		want  string
	}{
		{"ipv4 first usable", []string{"127.0.0.1", "10.70.50.9"}, 8888, "10.70.50.9:8888"},
		{"ipv6 bracketed", []string{"2001:db8::7"}, 443, "[2001:db8::7]:443"},
		{"address with port", []string{"10.70.50.9:4444"}, 22, "10.70.50.9:22"},
		{"mapped ipv4", []string{"::ffff:10.70.50.9"}, 80, "10.70.50.9:80"},
		{"only unusable", []string{"127.0.0.1", "0.0.0.0", "fe80::1"}, 22, ""},
		{"port out of range", []string{"10.70.50.9"}, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := machineevents.DirectCandidate(tc.addrs, tc.port)
			if tc.want == "" {
				if got != nil {
					t.Fatalf("candidate %q, want none", *got)
				}
				return
			}
			if got == nil || *got != tc.want {
				t.Fatalf("candidate %v, want %s", got, tc.want)
			}
		})
	}
}

// TestSameServicesIgnoresOrderAndPorts: a change is a different name set or a different publicRoute flag.
func TestSameServicesIgnoresOrderAndPorts(t *testing.T) {
	a := []machineevents.ServiceState{{Name: "web", PublicRoute: true}, {Name: "ssh"}}
	b := []machineevents.ServiceState{{Name: "ssh"}, {Name: "web", PublicRoute: true}}
	if !machineevents.SameServices(a, b) {
		t.Fatal("order must not matter")
	}
	if machineevents.SameServices(a, []machineevents.ServiceState{{Name: "web"}, {Name: "ssh"}}) {
		t.Fatal("a publicRoute change must be a change")
	}
	if machineevents.SameServices(a, []machineevents.ServiceState{{Name: "web", PublicRoute: true}}) {
		t.Fatal("a removed service must be a change")
	}
}

// TestServicesResyncQueuesEveryPolicyMachineOnce: on start, each machine with an accepted policy gets its full
// service set once. Running it again keeps one pending copy, and machines without a policy are skipped.
func TestServicesResyncQueuesEveryPolicyMachineOnce(t *testing.T) {
	st := storetest.Open(t)
	gpu := storetest.SeedMachine(t, st, "gpu1")
	lab := storetest.SeedMachine(t, st, "lab1")
	storetest.SeedMachine(t, st, "bare") // no accepted policy
	acceptedPolicy(t, st, gpu, 3, []any{"web", "HTTP", 8888, true}, []any{"ssh", "TCP", 22, false})
	acceptedPolicy(t, st, lab, 1)

	for i := 0; i < 2; i++ {
		n, err := machineevents.EnqueueServicesResync(t.Context(), st.Queries())
		if err != nil || n != 2 {
			t.Fatalf("resync %d: n=%d err=%v", i, n, err)
		}
	}
	events := pendingEvents(t, st, gpu, machineevents.TypeServicesChanged)
	if len(events) != 1 {
		t.Fatalf("pending services events for gpu1: %d, want 1", len(events))
	}
	ev := events[0]
	if ev["machineId"] != gpu.String() || ev["policyVersion"] != float64(3) {
		t.Fatalf("event header %v", ev)
	}
	services := ev["services"].([]any)
	first := services[0].(map[string]any)
	second := services[1].(map[string]any)
	if first["name"] != "ssh" || first["publicRoute"] != false || second["name"] != "web" || second["publicRoute"] != true {
		t.Fatalf("services %v (want sorted, full set)", services)
	}
	if got := pendingEvents(t, st, lab, machineevents.TypeServicesChanged); len(got) != 1 || len(got[0]["services"].([]any)) != 0 {
		t.Fatalf("lab machine with no services: %v", got)
	}
}

// TestAddressesChangedCarriesDirectCandidates: one addresses_changed lists every service with its candidate,
// or null when the machine has no usable address.
func TestAddressesChangedCarriesDirectCandidates(t *testing.T) {
	st := storetest.Open(t)
	gpu := storetest.SeedMachine(t, st, "gpu2")
	acceptedPolicy(t, st, gpu, 2, []any{"web", "HTTP", 8888, true}, []any{"ssh", "TCP", 22, false})
	if _, err := st.Pool().Exec(t.Context(), "UPDATE machines SET addresses = $2 WHERE id = $1", gpu, []string{"127.0.0.1", "10.70.50.9"}); err != nil {
		t.Fatal(err)
	}
	if err := machineevents.EnqueueAddressesChanged(t.Context(), st.Queries(), gpu); err != nil {
		t.Fatal(err)
	}
	if err := machineevents.EnqueueAddressesChanged(t.Context(), st.Queries(), gpu); err != nil {
		t.Fatal(err)
	}
	events := pendingEvents(t, st, gpu, machineevents.TypeAddressesChanged)
	if len(events) != 1 {
		t.Fatalf("addresses events: %d, want 1 (the newer one replaces the older)", len(events))
	}
	services := events[0]["services"].([]any)
	got := map[string]any{}
	for _, s := range services {
		item := s.(map[string]any)
		got[item["service"].(string)] = item["directCandidate"]
	}
	if got["ssh"] != "10.70.50.9:22" || got["web"] != "10.70.50.9:8888" {
		t.Fatalf("candidates %v", got)
	}
}

// TestServicesChangedShapeIsStrict: exactly the members Portal's contract names, at every level, with the
// validation Portal applies (positive version, DNS-label names, unique, at most 64).
func TestServicesChangedShapeIsStrict(t *testing.T) {
	machine := uuid.New()
	owner := uuid.New()
	p := machineevents.ServicesChangedPayload(machine, owner, 7, []machineevents.ServiceState{{Name: "ssh"}, {Name: "jupyter", PublicRoute: true}})
	if len(p) != 5 {
		t.Fatalf("top-level members %v, want exactly type, machineId, ownerUserId, policyVersion, services", p)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"machineId":"` + machine.String() + `","ownerUserId":"` + owner.String() + `","policyVersion":7,"services":[{"name":"jupyter","publicRoute":true},{"name":"ssh","publicRoute":false}],"type":"machine.services_changed"}`
	if string(raw) != want {
		t.Fatalf("body\n%s\nwant\n%s", raw, want)
	}
	if err := machineevents.ValidateServices(nil); err != nil {
		t.Fatalf("an empty set is allowed: %v", err)
	}
	big := make([]machineevents.ServiceState, 65)
	for i := range big {
		big[i] = machineevents.ServiceState{Name: "svc" + string(rune('a'+i%26)) + string(rune('a'+i/26))}
	}
	cases := map[string][]machineevents.ServiceState{
		"over 64":         big,
		"duplicate name":  {{Name: "web"}, {Name: "web", PublicRoute: true}},
		"not a DNS label": {{Name: "Web_App"}},
	}
	for name, set := range cases {
		if err := machineevents.ValidateServices(set); !errors.Is(err, machineevents.ErrServicesInvalid) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}
