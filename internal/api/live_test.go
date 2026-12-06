package api_test

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// fakeLive is a relay with one stored sample and a live stream the test feeds.
type fakeLive struct {
	mu       sync.Mutex
	stored   []map[string]any
	live     chan map[string]any
	watching int
}

func (f *fakeLive) Samples(context.Context, uuid.UUID, time.Time) ([]map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stored, nil
}

func (f *fakeLive) Live(ctx context.Context, _ uuid.UUID) (<-chan map[string]any, error) {
	f.mu.Lock()
	f.watching++
	f.mu.Unlock()
	out := make(chan map[string]any)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case s := <-f.live:
				out <- s
			}
		}
	}()
	return out, nil
}

// TestLiveStreamsRelaySamples: /live sends the latest stored sample at once, then the relay's live
// samples (watching switches the daemon to 2 s). Before, it only repeated stored samples of the
// last minute, so a machine without one never produced an event (「正在連線…」 forever).
func TestLiveStreamsRelaySamples(t *testing.T) {
	src := &fakeLive{
		stored: []map[string]any{{"at": "2026-12-05T19:00:00Z", "cpuPercent": 3.0}},
		live:   make(chan map[string]any, 1),
	}
	f := newFixtureMetrics(t, nil, nil, src)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.ts.URL+"/api/v1/machines/"+gpu.String()+"/live", nil)
	req.Header.Set("Authorization", "Bearer "+f.token("owner", nil))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	lines := bufio.NewScanner(resp.Body)
	next := func() string {
		for lines.Scan() {
			if data, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				return data
			}
		}
		t.Fatal("stream ended")
		return ""
	}
	if got := next(); !strings.Contains(got, `"cpuPercent":3`) || !strings.Contains(got, `"t":"2026-12-05T19:00:00Z"`) || strings.Contains(got, `"at"`) {
		t.Fatalf("first event %s, want the stored sample in the contract shape (t, not at)", got)
	}
	src.live <- map[string]any{"at": "2026-12-05T19:00:02Z", "cpuPercent": 42.0}
	if got := next(); !strings.Contains(got, `"cpuPercent":42`) || !strings.Contains(got, `"t":"2026-12-05T19:00:02Z"`) {
		t.Fatalf("second event %s, want the live sample", got)
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.watching != 1 {
		t.Fatalf("relay watchers %d, want 1", src.watching)
	}
}

// TestMetricsHistoryUsesContractShape: GET /metrics answers MetricsSample with "t" (the relay's
// payload says "at"); the dashboard's 24 小時 chart parses "t".
func TestMetricsHistoryUsesContractShape(t *testing.T) {
	src := &fakeLive{stored: []map[string]any{{"at": "2026-12-05T19:00:00Z", "cpuPercent": 3.0}}}
	f := newFixtureMetrics(t, nil, nil, src)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, f.ts.URL+"/api/v1/machines/"+gpu.String()+"/metrics?range=1h", nil)
	req.Header.Set("Authorization", "Bearer "+f.token("owner", nil))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"t":"2026-12-05T19:00:00Z"`) || strings.Contains(string(body), `"at"`) {
		t.Fatalf("status %d body %s, want samples with t", resp.StatusCode, body)
	}
}
