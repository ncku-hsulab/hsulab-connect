package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every response names the Portal origin in Timing-Allow-Origin, so the dashboard's slow-request
// diagnostics can read Resource Timing phases; preflights and errors included.
func TestTimingAllowOriginNamesPortal(t *testing.T) {
	const portal = "https://portal.hsulab.net"
	s := &Server{cfg: Config{CORSOrigin: portal}}
	h := s.cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	for _, req := range []*http.Request{
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/machines", nil),
		func() *http.Request {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/api/v1/machines", nil)
			r.Header.Set("Origin", portal)
			r.Header.Set("Access-Control-Request-Method", "GET")
			return r
		}(),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Timing-Allow-Origin"); got != portal {
			t.Fatalf("%s: Timing-Allow-Origin = %q, want %q", req.Method, got, portal)
		}
	}

	rec := httptest.NewRecorder()
	(&Server{}).cors(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if got := rec.Header().Get("Timing-Allow-Origin"); got != "" {
		t.Fatalf("no Portal origin configured: Timing-Allow-Origin = %q, want none", got)
	}
}
