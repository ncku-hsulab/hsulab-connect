package internalfeed_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestPresenceAddressesQueueAddressesChangedOnce: the daemon's addresses from presence are stored without
// ports or unusable entries; a change queues one machine.addresses_changed; the same addresses again queue nothing.
func TestPresenceAddressesQueueAddressesChangedOnce(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu5")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	post := func(addrs string) {
		t.Helper()
		body := fmt.Sprintf(`[{"machineId":%q,"online":true,"transport":"quic","addrs":%s,"at":"2026-11-30T00:00:00Z"}]`, machine.String(), addrs)
		resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/presence", body)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("presence status %d", resp.StatusCode)
		}
	}
	count := func() int {
		var n int
		if err := st.Pool().QueryRow(t.Context(),
			"SELECT count(*) FROM bridge_outbox WHERE channel = 'machine_event' AND done_at IS NULL AND machine_id = $1 AND payload->>'type' = 'machine.addresses_changed'",
			machine).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	post(`["10.70.50.9:4444","127.0.0.1","10.70.50.9","fe80::1"]`)
	var stored []string
	if err := st.Pool().QueryRow(t.Context(), "SELECT addresses FROM machines WHERE id = $1", machine).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0] != "10.70.50.9" {
		t.Fatalf("stored addresses %v, want only the usable IP", stored)
	}
	if n := count(); n != 1 {
		t.Fatalf("addresses_changed after a change: %d, want 1", n)
	}

	post(`["10.70.50.9"]`)
	if n := count(); n != 1 {
		t.Fatalf("unchanged addresses queued another event: %d", n)
	}
}
