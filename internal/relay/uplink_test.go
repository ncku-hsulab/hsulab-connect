package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestUplinkReportsFitAndSplit: report batches respect connect-api's count limit, and a batch it refuses is split so
// that only the refused item is lost, not the other machines' reports (audit F4).
func TestUplinkReportsFitAndSplit(t *testing.T) {
	r := startRelay(t, nil)
	var mu sync.Mutex
	accepted := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var items []map[string]any
		if err := json.NewDecoder(req.Body).Decode(&items); err != nil || len(items) > reportBatchLimit {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, it := range items {
			if it["bad"] == true {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		mu.Lock()
		for _, it := range items {
			accepted[it["id"].(string)] = true
		}
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u := newUplink(r.Relay, srv.URL, srv.Client())

	for m := range 12 {
		for i := range 100 {
			item := map[string]any{"type": "inventory", "machineId": fmt.Sprintf("m%d", m), "id": fmt.Sprintf("%d-%d", m, i)}
			if m == 3 && i == 7 {
				item["bad"] = true
			}
			u.report(item)
		}
	}
	for range 3 {
		u.flush(t.Context())
	}
	if len(accepted) != 1199 {
		t.Fatalf("accepted %d reports, want every one but the refused item (1199)", len(accepted))
	}
	if accepted["3-7"] {
		t.Fatal("the refused item was accepted")
	}

	// One machine cannot hold more than its share of the queue.
	for i := range maxQueuedReportsPerMachine + 50 {
		u.report(map[string]any{"type": "inventory", "machineId": "noisy", "id": fmt.Sprintf("n-%d", i)})
	}
	r.uplinkMu.Lock()
	queued := len(u.reportQ)
	r.uplinkMu.Unlock()
	if queued != maxQueuedReportsPerMachine {
		t.Fatalf("one machine queued %d reports, want %d", queued, maxQueuedReportsPerMachine)
	}
	// An oversized report is refused before it is queued.
	u.report(map[string]any{"type": "inventory", "machineId": "big", "blob": string(make([]byte, maxReportItemBytes))})
	r.uplinkMu.Lock()
	defer r.uplinkMu.Unlock()
	if len(u.reportQ) != queued {
		t.Fatal("an oversized report was queued")
	}
}

// TestUplinkPostsResultsAtOnce (PROTOCOL.md 12.27): a result someone waits for (a policy, command or account result)
// reaches connect-api within resultDelay, not on the next uplinkInterval tick. Other reports keep the batch, and the
// queue still leaves in order.
func TestUplinkPostsResultsAtOnce(t *testing.T) {
	r := startRelay(t, nil)
	posts := make(chan []map[string]any, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var items []map[string]any
		if err := json.NewDecoder(req.Body).Decode(&items); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.URL.Path == "/internal/reports" {
			posts <- items
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u := newUplink(r.Relay, srv.URL, srv.Client())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go u.run(ctx)

	// An inventory report waits for the tick.
	u.report(map[string]any{"type": "inventory", "machineId": "m1", "id": "inv"})
	select {
	case items := <-posts:
		t.Fatalf("an inventory report was posted before the tick: %v", items)
	case <-time.After(300 * time.Millisecond):
	}

	for _, kind := range []string{"policy_result", "command_result", "account_create_result", "account_removal_result"} {
		start := time.Now()
		u.report(map[string]any{"type": kind, "machineId": "m1", "id": kind})
		select {
		case items := <-posts:
			if took := time.Since(start); took > time.Second {
				t.Fatalf("%s took %s", kind, took)
			}
			last := items[len(items)-1]
			if last["id"] != kind {
				t.Fatalf("%s: posted %v", kind, items)
			}
			// The queued inventory report leaves with the first result, ahead of it.
			if kind == "policy_result" && (len(items) != 2 || items[0]["id"] != "inv") {
				t.Fatalf("the queue did not leave in order: %v", items)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s was not posted at once", kind)
		}
	}
}
