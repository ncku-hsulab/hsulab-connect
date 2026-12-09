package apimetrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestMiddlewareCountsRoutePatterns: requests are counted by the mux pattern, never the raw path, and streams are not timed.
func TestMiddlewareCountsRoutePatterns(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/machines/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("GET /api/v1/machines/{id}/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
	})
	h := Middleware(mux, false)
	for _, path := range []string{"/api/v1/machines/a", "/api/v1/machines/b", "/api/v1/machines/c/live", "/nowhere"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	}
	if got := HTTPRequests.Value("/api/v1/machines/{id}", "GET", "404"); got != 2 {
		t.Fatalf("pattern count = %d, want 2", got)
	}
	if got := HTTPRequests.Value("unmatched", "GET", "404"); got != 1 {
		t.Fatalf("unmatched count = %d, want 1", got)
	}
	if got := HTTPRequests.Value("/api/v1/machines/{id}/live", "GET", "200"); got != 1 {
		t.Fatalf("stream count = %d, want 1", got)
	}
	if got := HTTPDuration.Count("machines"); got != 2 {
		t.Fatalf("timed requests = %d, want 2 (the stream is not timed)", got)
	}
	if got := HTTPDuration.Count("other"); got != 1 {
		t.Fatalf("unmatched requests timed = %d, want 1", got)
	}
}

func TestBridgeCallAndRateLimitLabels(t *testing.T) {
	BridgeCall("/api/v1/connect-bridge/notify", 202, time.Millisecond)
	BridgeCall("/api/v1/connect-bridge/notify", 409, time.Millisecond)
	BridgeCall("/api/v1/connect-bridge/notify", 0, time.Millisecond)
	for _, result := range []string{"2xx", "409", "error"} {
		if BridgeRequests.Value("notify", result) != 1 {
			t.Errorf("bridge result %s not counted", result)
		}
	}
	RateLimit("deny-ip:203.0.113.9")
	if RateLimited.Value("deny-ip") != 1 {
		t.Error("the limit name is the key's prefix only")
	}
}
