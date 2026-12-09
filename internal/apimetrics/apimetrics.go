// Package apimetrics holds connect-api's live metric families: one process-wide set that the packages of the API count
// into, written on the private scrape listener (CONNECT_METRICS_ADDR) next to the info metrics. Label values come from
// small sets (route patterns, codes, kinds); IDs never become labels here.
package apimetrics

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
)

// LatencyBuckets are the request latency buckets (seconds), the same as Portal's.
var LatencyBuckets = []float64{0.005, 0.025, 0.1, 0.25, 0.5, 1, 2.5, 10}

// The families. Gauges read from the database or the pool are added by the scrape handler (api.MetricsHandler).
var (
	Registry promtext.Registry

	HTTPRequests = promtext.NewCounterVec("hsulab_connect_http_requests_total",
		"Public API requests by route pattern, method and status code.", "route", "method", "code")
	HTTPDuration = promtext.NewHistogramVec("hsulab_connect_http_request_duration_seconds",
		"Public API response time by area (first path segment after /api/v1), streams excluded.", LatencyBuckets, "area")
	InternalRequests = promtext.NewCounterVec("hsulab_connect_internal_requests_total",
		"Relay-facing internal API requests (feed, snapshot, presence, audit, reports, proofs, views) by route and status code.",
		"route", "code")
	FeedStreams = newLevel("hsulab_connect_feed_streams_open", "Feed streams to relays open on this replica.")
	RateLimited = promtext.NewCounterVec("hsulab_connect_rate_limited_total",
		"Requests refused by an API rate limit (429), by limit.", "limit")
	PolicyUploads = promtext.NewCounterVec("hsulab_connect_policy_uploads_total",
		"Signed policy versions offered to the API, by result (accepted, refused) and refusal code (at most 64 series).", "result", "code").Limit(64)
	AccessChanges = promtext.NewCounterVec("hsulab_connect_access_changes_total",
		"Access changes recorded, by change kind and source (user, system, expiry).", "kind", "source")
	AccessChangesCleared = promtext.NewCounterVec("hsulab_connect_access_changes_cleared_total",
		"Access changes lifted (a later signed policy, a re-enabled user), by change kind.", "kind")
	PendingDecisions = promtext.NewCounterVec("hsulab_connect_pending_decisions_total",
		"Pending-decision transitions (access, signing, device-link and account-confirmation requests), by kind and transition.",
		"kind", "transition")
	BridgeRequests = promtext.NewCounterVec("hsulab_connect_bridge_requests_total",
		"Calls to Portal's connect-bridge, by bridge path and result (2xx, 4xx, 409, 429, 5xx, error).", "path", "result")
	BridgeDuration = promtext.NewHistogramVec("hsulab_connect_bridge_request_duration_seconds",
		"Response time of Portal's connect-bridge, by bridge path.", LatencyBuckets, "path")
	BridgeRefused = promtext.NewCounterVec("hsulab_connect_bridge_refused_total",
		"Entries Portal refused inside a 2xx bridge answer, by bridge path and code (at most 64 series).", "path", "code").Limit(64)
	DirectoryPolls = promtext.NewCounterVec("hsulab_connect_directory_polls_total",
		"Directory long polls to Portal by the leader, by result (applied, unchanged, conflict, credential_rejected, rate_limited, error).",
		"result")
	DirectoryLeader   = newLevel("hsulab_connect_directory_leader", "1 on the replica that holds the directory leader lock.")
	DirectoryLastSync = newLevel("hsulab_connect_directory_last_sync_timestamp_seconds",
		"When this replica last completed a directory poll (Unix time; 0: never since start).")
)

func init() {
	Registry.Register(HTTPRequests, HTTPDuration, InternalRequests, FeedStreams, RateLimited, PolicyUploads,
		AccessChanges, AccessChangesCleared, PendingDecisions, BridgeRequests, BridgeDuration, BridgeRefused,
		DirectoryPolls, DirectoryLeader, DirectoryLastSync,
		promtext.BuildInfo("hsulab_connect_build_info", "Build of the running connect-api: Connect protocol module version and VCS revision."))
}

// Level is a gauge set by its owner.
type Level struct {
	*promtext.Computed
	v atomicFloat
}

func newLevel(name, help string) *Level {
	l := &Level{}
	l.Computed = promtext.NewGauge(name, help, l.v.load)
	return l
}

// Set sets the gauge.
func (l *Level) Set(v float64) { l.v.store(v) }

// Add changes the gauge by d.
func (l *Level) Add(d float64) { l.v.add(d) }

// Value is the current value.
func (l *Level) Value() float64 { return l.v.load() }

// BridgeCall records one connect-bridge call: its path (the part after /api/v1/connect-bridge/), its HTTP status (0 for a
// transport error) and how long it took.
func BridgeCall(path string, status int, took time.Duration) {
	name := strings.TrimPrefix(path, "/api/v1/connect-bridge/")
	if i := strings.IndexAny(name, "?/"); i >= 0 {
		name = name[:i]
	}
	name = promtext.Label(name)
	BridgeRequests.Inc(name, statusResult(status))
	BridgeDuration.Observe(took.Seconds(), name)
}

func statusResult(status int) string {
	switch {
	case status == 0:
		return "error"
	case status == http.StatusConflict || status == http.StatusTooManyRequests:
		return strconv.Itoa(status)
	case status >= 200 && status < 600:
		return strconv.Itoa(status/100) + "xx"
	}
	return "error"
}

// RateLimit records a refusal of the limiter key's limit: the part of the key before ':' (live, enroll, deny-ip, ...).
func RateLimit(key string) {
	limit, _, _ := strings.Cut(key, ":")
	RateLimited.Inc(promtext.Label(limit))
}

// AreaOf is the first path segment after /api/v1 ("machines", "requests"), or "other".
func AreaOf(route string) string {
	rest, ok := strings.CutPrefix(route, "/api/v1/")
	if !ok {
		return "other"
	}
	area, _, _ := strings.Cut(rest, "/")
	if area == "" {
		return "other"
	}
	return promtext.Label(area)
}

// Middleware counts the requests of a ServeMux by their route pattern. Server-Sent Events streams are counted but not
// timed: their duration is the whole stream. internal selects the internal family.
func Middleware(next http.Handler, internal bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		route := routeOf(r.Pattern)
		code := strconv.Itoa(rec.status)
		if internal {
			InternalRequests.Inc(route, code)
			return
		}
		HTTPRequests.Inc(route, r.Method, code)
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") {
			HTTPDuration.Observe(time.Since(started).Seconds(), AreaOf(route))
		}
	})
}

// routeOf drops the method from a ServeMux pattern ("GET /api/v1/machines/{id}" → "/api/v1/machines/{id}"). A request
// no pattern matched is "unmatched", so raw paths never become series.
func routeOf(pattern string) string {
	if pattern == "" {
		return "unmatched"
	}
	if _, path, ok := strings.Cut(pattern, " "); ok {
		return path
	}
	return pattern
}

// statusRecorder keeps the status a handler wrote. It passes Flush and the response controller through.
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wrote {
		s.status, s.wrote = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	s.wrote = true
	return s.ResponseWriter.Write(b)
}

// Flush supports Server-Sent Events through the recorder.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the connection (read deadlines, flushes).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
