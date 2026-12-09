package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestInfoMetricsLabelEscaping(t *testing.T) {
	machineID, userID, routeID := uuid.New(), uuid.New(), uuid.New()
	name := "測試\"\\\n"
	got := formatInfoMetrics(
		[]db.ListMachineInfoMetricsRow{{ID: machineID, Name: name, Kind: "PERSONAL", OwnerUserID: userID}},
		[]db.ListUserInfoMetricsRow{{ID: userID, Username: name}},
		[]db.ListRouteInfoMetricsRow{{RouteID: routeID, MachineID: machineID, Host: name}},
	)
	want := fmt.Sprintf(`# HELP hsulab_connect_machine_info Connect machine inventory.
# TYPE hsulab_connect_machine_info gauge
hsulab_connect_machine_info{machine_id="%s",name="測試\"\\\n",kind="PERSONAL",owner_user_id="%s"} 1
# HELP hsulab_connect_user_info Connect machine owners and users with an open pipe or recent session.
# TYPE hsulab_connect_user_info gauge
hsulab_connect_user_info{user_id="%s",username="測試\"\\\n"} 1
# HELP hsulab_connect_route_info Connect directory machine routes.
# TYPE hsulab_connect_route_info gauge
hsulab_connect_route_info{route_id="%s",machine_id="%s",host="測試\"\\\n"} 1
`, machineID, userID, userID, routeID, machineID)
	if got != want {
		t.Fatalf("metrics text = %q, want %q", got, want)
	}
}

func TestInfoMetricsActivityAndCache(t *testing.T) {
	st := storetest.Open(t)
	machineID, recent, active, old, owner := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	routeID, otherRouteID, otherMachineID := uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint)
	      VALUES ($1, 'personal-pve', 'PERSONAL', $2, decode(repeat('00', 32), 'hex'), repeat('0', 64))`, machineID, owner)
	exec(`INSERT INTO directory_users (id, username, status, email, name, picture)
	      VALUES ($1, 'recent', 'ACTIVE', 'private@example.test', 'Private Directory Name', 'https://example.test/private'),
	             ($2, 'active', 'ACTIVE', NULL, NULL, NULL),
	             ($3, 'old', 'ACTIVE', NULL, NULL, NULL),
	             ($4, 'owner', 'ACTIVE', NULL, NULL, NULL)`, recent, active, old, owner)
	exec(`INSERT INTO machine_sessions (id, machine_id, user_id, kind, started_at, ended_at)
	      VALUES (gen_random_uuid(), $1, $2, 'SSH', now() - interval '31 days', now() - interval '1 day'),
	             (gen_random_uuid(), $1, $3, 'FORWARD', now() - interval '32 days', now() - interval '31 days')`, machineID, recent, old)
	exec(`INSERT INTO directory_machine_routes (route_id, machine_id, host, service, mode, revision)
	      VALUES ($1, $2, 'app.example.test', 'web', 'TUNNEL', 1),
	             ($3, $4, 'other.example.test', 'web', 'DIRECT', 1)`, routeID, machineID, otherRouteID, otherMachineID)

	var relayCalls atomic.Int32
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/internal/metrics/active-users" {
			http.NotFound(w, r)
			return
		}
		relayCalls.Add(1)
		_ = json.NewEncoder(w).Encode([]uuid.UUID{active})
	}))
	defer relay.Close()
	h := InfoMetricsHandler(st.Queries(), NewRelayMetrics(relay.URL, relay.Client()), nil)
	scrape := func() string {
		t.Helper()
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		if resp.Code != http.StatusOK || resp.Header().Get("Content-Type") != "text/plain; version=0.0.4" {
			t.Fatalf("scrape response: %d, %s", resp.Code, resp.Header().Get("Content-Type"))
		}
		return resp.Body.String()
	}
	body := scrape()
	for _, line := range []string{
		fmt.Sprintf("hsulab_connect_machine_info{machine_id=%q,name=\"personal-pve\",kind=\"PERSONAL\",owner_user_id=%q} 1\n", machineID, owner),
		fmt.Sprintf("hsulab_connect_user_info{user_id=%q,username=\"recent\"} 1\n", recent),
		fmt.Sprintf("hsulab_connect_user_info{user_id=%q,username=\"active\"} 1\n", active),
		fmt.Sprintf("hsulab_connect_user_info{user_id=%q,username=\"owner\"} 1\n", owner),
		fmt.Sprintf("hsulab_connect_route_info{route_id=%q,machine_id=%q,host=\"app.example.test\"} 1\n", routeID, machineID),
		fmt.Sprintf("hsulab_connect_route_info{route_id=%q,machine_id=%q,host=\"other.example.test\"} 1\n", otherRouteID, otherMachineID),
	} {
		if n := strings.Count(body, line); n != 1 {
			t.Errorf("found %d samples for %q", n, line)
		}
	}
	if n := strings.Count(body, "hsulab_connect_user_info{"); n != 3 || strings.Contains(strings.ToLower(body), "private") {
		t.Error("the scrape included unrequested users or user fields")
	}
	exec("UPDATE machines SET name = 'renamed' WHERE id = $1", machineID)
	exec("UPDATE directory_machine_routes SET host = 'renamed.example.test' WHERE route_id = $1", routeID)
	if body != scrape() || relayCalls.Load() != 1 {
		t.Error("a scrape within the cache interval refreshed the lookup")
	}
}
