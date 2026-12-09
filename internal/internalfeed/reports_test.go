package internalfeed_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// postItems posts the relay's typed report items to /internal/reports and requires 204.
func postItems(t *testing.T, srv *httptest.Server, items ...map[string]any) {
	t.Helper()
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/reports", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("reports status %d", resp.StatusCode)
	}
}

func inventoryHash(t *testing.T, st *store.Store, machine uuid.UUID) string {
	t.Helper()
	var hash *string
	if err := st.Pool().QueryRow(t.Context(), "SELECT inventory_hash FROM machines WHERE id = $1", machine).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == nil {
		return ""
	}
	return *hash
}

// TestTypedInventoryIsStored: an inventory item from a machine's plain report stores its hash, and a repeat changes nothing.
func TestTypedInventoryIsStored(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	hash := strings.Repeat("a", 64)
	item := map[string]any{
		"type": "inventory", "machineId": machine.String(), "at": "2026-12-09T10:00:00Z",
		"hash": hash, "cpuModel": "Test CPU", "cpuCores": 8,
	}
	postItems(t, srv, item)
	if got := inventoryHash(t, st, machine); got != hash {
		t.Fatalf("inventory hash %q, want %q", got, hash)
	}
	postItems(t, srv, item)
	if got := inventoryHash(t, st, machine); got != hash {
		t.Fatalf("repeated inventory changed the hash to %q", got)
	}
}

// TestUnknownReportTypeIsRefused: an item whose type is not a report kind is refused and writes nothing.
func TestUnknownReportTypeIsRefused(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	postItems(t, srv, map[string]any{"type": "machine_report", "machineId": machine.String(), "reportBase64": "AAAA"})
	postItems(t, srv, map[string]any{"type": "inventory", "machineId": machine.String(), "hash": "short"})
	if got := inventoryHash(t, st, machine); got != "" {
		t.Fatalf("refused items wrote the inventory hash %q", got)
	}
}
