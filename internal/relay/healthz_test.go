package relay

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestHealthzFollowsServeState checks the probe contract: 503 until Serve has started the
// listeners, 200 "ok" while serving, and 503 again once shutdown begins.
func TestHealthzFollowsServeState(t *testing.T) {
	r := &Relay{}
	h := r.metricsMux()
	check := func(want int, body string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != want || rec.Body.String() != body {
			t.Fatalf("/healthz = %d %q, want %d %q", rec.Code, rec.Body.String(), want, body)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Fatalf("Content-Type = %q", got)
		}
	}
	check(http.StatusServiceUnavailable, "unavailable")
	r.ready.Store(true)
	check(http.StatusOK, "ok")
	r.ready.Store(false)
	check(http.StatusServiceUnavailable, "unavailable")
}

// TestHealthzOnMetricsListener checks the live listener once Serve is running.
func TestHealthzOnMetricsListener(t *testing.T) {
	tr := startRelay(t, nil)
	url := "http://" + tr.MetricsAddr().String() + "/healthz"
	deadline := time.Now().Add(10 * time.Second)
	for {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				if string(body) != "ok" {
					t.Fatalf("body = %q, want ok", body)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("/healthz never became ready (last error %v)", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
