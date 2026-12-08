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
	machineID, userID := uuid.New(), uuid.New()
	name := "測試\"\\\n"
	got := formatInfoMetrics(
		[]db.ListMachineInfoMetricsRow{{ID: machineID, Name: name, Kind: "PERSONAL", OwnerUserID: userID}},
		[]db.ListUserInfoMetricsRow{{ID: userID, Username: name}},
	)
	want := fmt.Sprintf(`# HELP hsulab_connect_machine_info Connect machine inventory.
# TYPE hsulab_connect_machine_info gauge
hsulab_connect_machine_info{machine_id="%s",name="測試\"\\\n",kind="PERSONAL",owner_user_id="%s"} 1
# HELP hsulab_connect_user_info Connect users with an open pipe or recent session.
# TYPE hsulab_connect_user_info gauge
hsulab_connect_user_info{user_id="%s",username="測試\"\\\n"} 1
`, machineID, userID, userID)
	if got != want {
		t.Fatalf("metrics text = %q, want %q", got, want)
	}
}

func TestInfoMetricsActivityAndCache(t *testing.T) {
	st := storetest.Open(t)
	machineID, recent, active, old, idle := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint)
	      VALUES ($1, 'lab-pve', 'LAB', $2, decode(repeat('00', 32), 'hex'), repeat('0', 64))`, machineID, idle)
	exec(`INSERT INTO directory_users (id, username, status, email, name, picture)
	      VALUES ($1, 'recent', 'ACTIVE', 'private@example.test', 'Private Name', 'https://example.test/private'),
	             ($2, 'active', 'ACTIVE', NULL, NULL, NULL),
	             ($3, 'old', 'ACTIVE', NULL, NULL, NULL),
	             ($4, 'idle', 'ACTIVE', NULL, NULL, NULL)`, recent, active, old, idle)
	exec(`INSERT INTO machine_sessions (id, machine_id, user_id, kind, started_at, ended_at)
	      VALUES (gen_random_uuid(), $1, $2, 'SSH', now() - interval '31 days', now() - interval '1 day'),
	             (gen_random_uuid(), $1, $3, 'FORWARD', now() - interval '32 days', now() - interval '31 days')`, machineID, recent, old)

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
	h := InfoMetricsHandler(st.Queries(), NewRelayMetrics(relay.URL, relay.Client()))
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
		fmt.Sprintf("hsulab_connect_machine_info{machine_id=%q,name=\"lab-pve\",kind=\"LAB\",owner_user_id=%q} 1\n", machineID, idle),
		fmt.Sprintf("hsulab_connect_user_info{user_id=%q,username=\"recent\"} 1\n", recent),
		fmt.Sprintf("hsulab_connect_user_info{user_id=%q,username=\"active\"} 1\n", active),
	} {
		if n := strings.Count(body, line); n != 1 {
			t.Errorf("found %d samples for %q", n, line)
		}
	}
	if n := strings.Count(body, "hsulab_connect_user_info{"); n != 2 || strings.Contains(body, "private") || strings.Contains(body, "Private Name") {
		t.Error("the scrape included unrequested users or user fields")
	}
	exec("UPDATE machines SET name = 'renamed' WHERE id = $1", machineID)
	if body != scrape() || relayCalls.Load() != 1 {
		t.Error("a scrape within the cache interval refreshed the lookup")
	}
}
