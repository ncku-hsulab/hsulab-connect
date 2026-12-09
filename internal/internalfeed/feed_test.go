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

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestFeedResumesAfterSeq: the relay reconnects with its last seq and receives only newer items, in order.
func TestFeedResumesAfterSeq(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	var seqs []int64
	for i := 0; i < 3; i++ {
		rec, err := accesschange.Record(t.Context(), st.Queries(), accesschange.Change{
			Kind: accesschange.KindGrantRevoked, MachineID: machine, GrantID: uuid.New(),
		})
		if err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, rec.Seq)
	}
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()

	// Each change also appends an access_view hint (PROTOCOL.md 12.17); only the changes are compared.
	var got []map[string]any
	for _, line := range readLines(t, srv.URL+fmt.Sprintf("/internal/feed?after=%d", seqs[0]), 4) {
		if line["kind"] == "access_change" {
			got = append(got, line)
		}
	}
	if len(got) != 2 {
		t.Fatalf("lines %d, want 2", len(got))
	}
	if int64(got[0]["seq"].(float64)) != seqs[1] || int64(got[1]["seq"].(float64)) != seqs[2] {
		t.Fatalf("seqs %v, want %v then %v", got, seqs[1], seqs[2])
	}
	if got[0]["kind"] != "access_change" || got[0]["machineId"] != machine.String() {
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

// TestPresenceTransportSwitchAndLastSeen: a carrier switch while online updates the transport, and
// going offline records when the machine was last seen online.
func TestPresenceTransportSwitchAndLastSeen(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	post := func(online bool, transport string) {
		t.Helper()
		body := fmt.Sprintf(`[{"machineId":%q,"online":%t,"transport":%q,"addrs":[],"at":"2026-11-29T00:00:00Z"}]`, machine.String(), online, transport)
		resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/presence", body)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("presence status %d", resp.StatusCode)
		}
	}
	read := func() (online bool, transport *string, last time.Time) {
		t.Helper()
		if err := st.Pool().QueryRow(t.Context(), "SELECT online, transport, last_online_at FROM machines WHERE id = $1", machine).Scan(&online, &transport, &last); err != nil {
			t.Fatal(err)
		}
		return
	}
	post(true, "tcp")
	_, _, since := read()
	post(true, "quic")
	if online, transport, last := read(); !online || transport == nil || *transport != "quic" || !last.Equal(since) {
		t.Fatalf("after switch: online %v transport %v last %v (since %v)", online, transport, last, since)
	}
	// The WebSocket tunnel is stored as its own transport (the machines CHECK allows it).
	post(true, "ws-tunnel")
	if _, transport, _ := read(); transport == nil || *transport != "ws-tunnel" {
		t.Fatalf("tunnel transport %v", transport)
	}
	time.Sleep(20 * time.Millisecond)
	post(false, "")
	if online, transport, last := read(); online || transport != nil || !last.After(since) {
		t.Fatalf("after offline: online %v transport %v last %v, want later than %v", online, transport, last, since)
	}
	// An empty batch is the relay's heartbeat.
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/presence", "[]")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("heartbeat status %d", resp.StatusCode)
	}
}

// TestDaemonHelloStoresVersionAndApplied: the Hello report stores the daemon version and OS and
// marks the held policy version applied when it is the current one.
func TestDaemonHelloStoresVersionAndApplied(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	if _, err := st.Pool().Exec(t.Context(), "UPDATE machines SET policy_version = 2, policy_envelope = '{}' WHERE id = $1", machine); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	// daemon_hello is the relay's item for a daemon's Hello report (PROTOCOL.md 8.9): it stores the version and applied policy.
	frame := map[string]any{
		"type": "daemon_hello", "machineId": machine.String(), "at": "2026-12-05T19:03:20Z",
		"daemonVersion": "v0.1.18", "os": "darwin", "policyVersion": 2,
	}
	raw, err := json.Marshal([]map[string]any{frame})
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
	var version, os *string
	var applied *int64
	if err := st.Pool().QueryRow(t.Context(), "SELECT daemon_version, os, applied_policy_version FROM machines WHERE id = $1", machine).Scan(&version, &os, &applied); err != nil {
		t.Fatal(err)
	}
	if version == nil || *version != "v0.1.18" || os == nil || *os != "darwin" || applied == nil || *applied != 2 {
		t.Fatalf("daemon_version %v os %v applied %v", version, os, applied)
	}
}

// TestFeedWakesOnAnotherWriter: with the wake listener up, the stream waits 30 s between safety reads, so a row
// written outside this process's transactions (another replica, a plain query) arrives through NOTIFY.
func TestFeedWakesOnAnotherWriter(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	ctx, cancel := context.WithCancel(context.Background())
	listened := make(chan struct{})
	go func() { st.Listen(ctx, slog.Default()); close(listened) }()
	t.Cleanup(func() { cancel(); <-listened })
	for deadline := time.Now().Add(5 * time.Second); !st.Listening(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the wake listener did not start")
		}
	}
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	reqCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, srv.URL+"/internal/feed?after=0", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	time.Sleep(100 * time.Millisecond) // The stream read nothing and waits.
	written := time.Now()
	if _, err := accesschange.Record(t.Context(), st.Queries(), accesschange.Change{
		Kind: accesschange.KindGrantRevoked, MachineID: machine, GrantID: uuid.New(),
	}); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() {
		t.Fatalf("no feed line: %v", sc.Err())
	}
	if took := time.Since(written); took > 2*time.Second {
		t.Fatalf("the feed line took %v", took)
	}
}
