package internalfeed_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRouteStateReplacesHealth: a route_state report replaces the stored health of the machine, names
// are mapped to the stored values, and entries that are not UUIDs are dropped (PROTOCOL.md 12.1a).
func TestRouteStateReplacesHealth(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu2")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()

	first, second := uuid.NewString(), uuid.NewString()
	post := func(body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/internal/reports", strings.NewReader(signedBody(t, st, body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("reports status %d", resp.StatusCode)
		}
	}
	post(`[{"type":"route_state","machineId":"` + machine.String() + `","routes":[` +
		`{"routeId":"` + first + `","health":"ROUTE_HEALTH_OK"},` +
		`{"routeId":"` + second + `","health":"ROUTE_HEALTH_SERVICE_DOWN"},` +
		`{"routeId":"not-a-uuid","health":"ROUTE_HEALTH_OK"}]}]`)

	health := func() map[string]string {
		rows, err := st.Pool().Query(t.Context(), "SELECT route_id::text, health FROM machine_route_state WHERE machine_id = $1", machine)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var id, h string
			if err := rows.Scan(&id, &h); err != nil {
				t.Fatal(err)
			}
			out[id] = h
		}
		return out
	}
	got := health()
	if len(got) != 2 || got[first] != "OK" || got[second] != "SERVICE_DOWN" {
		t.Fatalf("stored route health %v", got)
	}

	// A later report replaces the whole set, so a route that disappeared is no longer reported.
	post(`[{"type":"route_state","machineId":"` + machine.String() + `","routes":[{"routeId":"` + second + `","health":"ROUTE_HEALTH_PORT_NOT_LISTENING"}]}]`)
	got = health()
	if len(got) != 1 || got[second] != "PORT_NOT_LISTENING" {
		t.Fatalf("after replacement %v", got)
	}
}
