package internalfeed_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestFeedResumesAfterSeq: the relay reconnects with its last seq and receives only newer items, in order.
func TestFeedResumesAfterSeq(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	var seqs []int64
	for i := 0; i < 3; i++ {
		seq, err := store.AppendFeed(t.Context(), st.Queries(), "revocation", &machine, map[string]any{"kind": "grant", "grantId": uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, seq)
	}
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()

	got := readLines(t, srv.URL+fmt.Sprintf("/internal/feed?after=%d", seqs[0]), 2)
	if len(got) != 2 {
		t.Fatalf("lines %d, want 2", len(got))
	}
	if int64(got[0]["seq"].(float64)) != seqs[1] || int64(got[1]["seq"].(float64)) != seqs[2] {
		t.Fatalf("seqs %v, want %v then %v", got, seqs[1], seqs[2])
	}
	if got[0]["kind"] != "revocation" || got[0]["machineId"] != machine.String() {
		t.Fatalf("item shape %v", got[0])
	}
	resp, err := postOrGet(t, http.MethodGet, srv.URL+"/internal/feed?after=-1", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative after: %d", resp.StatusCode)
	}
}

// TestPresenceAndAuditWrites: presence changes the machine row; audit batches are stored.
func TestPresenceAndAuditWrites(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	body := fmt.Sprintf(`[{"machineId":%q,"online":true,"transport":"quic","addrs":[],"at":"2026-11-29T00:00:00Z"}]`, machine.String())
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/presence", body)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("presence status %d", resp.StatusCode)
	}
	var online bool
	if err := st.Pool().QueryRow(t.Context(), "SELECT online FROM machines WHERE id = $1", machine).Scan(&online); err != nil || !online {
		t.Fatalf("online %v err %v", online, err)
	}
	audit := fmt.Sprintf(`[{"at":"2026-11-29T00:00:00Z","machineId":%q,"action":"session.open","transport":"quic"}]`, machine.String())
	resp, err = postOrGet(t, http.MethodPost, srv.URL+"/internal/audit", audit)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var n int
	if err := st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'session.open'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit rows %d err %v", n, err)
	}
}

// readLines reads up to n JSON lines from a feed stream, then closes it.
func readLines(t *testing.T, url string, n int) []map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out []map[string]any
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() && len(out) < n {
		var item map[string]any
		if err := json.Unmarshal(sc.Bytes(), &item); err != nil {
			t.Fatal(err)
		}
		out = append(out, item)
	}
	return out
}

// postOrGet sends a request with a bounded context and a JSON body when body is set.
func postOrGet(t *testing.T, method, url, body string) (*http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return http.DefaultClient.Do(req)
}
