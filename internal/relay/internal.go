package relay

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Internal API served to connect-api (PROTOCOL.md section 7, metrics pull). It is mTLS-protected on
// its own listener and never exposed on the public TLS port.
//
//	GET /internal/machines/{id}/metrics?range=24h   stored samples, oldest first
//	GET /internal/machines/{id}/metrics/live        Server-Sent Events; sets MetricsMode while open
//
// Live mode is a contract addition: connect-api opens the SSE stream while a dashboard page watches
// the machine, and closes it when the page leaves.

// liveKeepalive keeps SSE connections open through proxies.
const liveKeepalive = 15 * time.Second

// maxMetricsRange is the longest range the stored rings can answer.
const maxMetricsRange = metricsRetention

func (r *Relay) internalMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/machines/{id}/metrics", r.handleMetricsRange)
	mux.HandleFunc("GET /internal/machines/{id}/metrics/live", r.handleMetricsLive)
	mux.HandleFunc("GET /internal/metrics/active-users", r.handleActiveUsers)
	return mux
}

func (r *Relay) handleActiveUsers(w http.ResponseWriter, _ *http.Request) {
	r.hub.mu.Lock()
	users := make(map[string]struct{})
	for p := range r.hub.pipes {
		if p.userID != "" {
			users[p.userID] = struct{}{}
		}
	}
	r.hub.mu.Unlock()
	ids := make([]string, 0, len(users))
	for id := range users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	writeJSON(w, http.StatusOK, ids)
}

func (r *Relay) metricsMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		r.metrics.write(w)
	})
	mux.HandleFunc("GET /healthz", r.handleHealthz)
	return mux
}

// handleHealthz answers kubelet probes on the metrics listener. It reports only whether the relay
// is serving: 200 "ok" after Serve starts the listeners, 503 "unavailable" before and during shutdown.
// It is unauthenticated and exposes no state.
func (r *Relay) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !r.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "unavailable")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
}

// handleMetricsRange answers a range query from the in-memory ring.
func (r *Relay) handleMetricsRange(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	if !r.dir.knownMachine(id) {
		writeProblem(w, http.StatusNotFound, "machine_unknown")
		return
	}
	span := maxMetricsRange
	if raw := req.URL.Query().Get("range"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 || d > maxMetricsRange {
			writeProblem(w, http.StatusBadRequest, "range_invalid")
			return
		}
		span = d
	}
	samples := r.meta.rangeSamples(id, span)
	if samples == nil {
		samples = []sample{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"machineId": id, "samples": samples})
}

// handleMetricsLive streams samples as they arrive while the connection stays open.
func (r *Relay) handleMetricsLive(w http.ResponseWriter, req *http.Request) {
	id := req.PathValue("id")
	if !r.dir.knownMachine(id) {
		writeProblem(w, http.StatusNotFound, "machine_unknown")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeProblem(w, http.StatusInternalServerError, "streaming_unsupported")
		return
	}
	ch, cancel := r.meta.watch(id)
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	keepalive := time.NewTicker(liveKeepalive)
	defer keepalive.Stop()
	enc := json.NewEncoder(w)
	for {
		select {
		case <-req.Context().Done():
			return
		case <-r.closing:
			return
		case s := <-ch:
			if _, err := w.Write([]byte("data: ")); err != nil {
				return
			}
			if err := enc.Encode(s); err != nil {
				return
			}
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// writeJSON writes a JSON body with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeProblem writes a problem with a stable code, in the style of connect-api errors.
func writeProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "code": code})
}

// gauges returns the gauges computed at scrape time.
func (r *Relay) gauges() []gauge {
	return []gauge{
		{name: "relay_machines_online", help: "Machines with an active control stream.", value: func() float64 {
			_, _, online := r.hub.carrierCounts()
			return float64(online)
		}},
		{name: "relay_daemon_carriers", help: "Daemon transport sessions (carriers) currently admitted.", value: func() float64 {
			daemons, _, _ := r.hub.carrierCounts()
			return float64(daemons)
		}},
		{name: "relay_cli_carriers", help: "CLI transport sessions currently admitted.", value: func() float64 {
			_, clis, _ := r.hub.carrierCounts()
			return float64(clis)
		}},
		{name: "relay_streams_open", help: "Open data streams (pipes) across all machines.", value: func() float64 {
			_, total := r.hub.streamCounts()
			return float64(total)
		}},
		{name: "relay_feed_seq", help: "Last applied connect-api feed sequence number.", value: func() float64 {
			return float64(r.dir.lastFeedSeq())
		}},
	}
}

// controlType names a control frame for metrics: the oneof variant, e.g. "route_state".
func controlType(env *controlv1.Envelope) string {
	name := fmt.Sprintf("%T", env.GetBody())
	i := strings.LastIndex(name, ".Envelope_")
	if i < 0 {
		return "unknown"
	}
	name = name[i+len(".Envelope_"):]
	if name == "" {
		return "unknown"
	}
	var b strings.Builder
	for i, ch := range name {
		if unicode.IsUpper(ch) {
			if i > 0 {
				b.WriteByte('_')
			}
			ch = unicode.ToLower(ch)
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// metricLabel keeps a daemon-reported string to a short, safe label value.
func metricLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	if len(s) > 32 {
		return "other"
	}
	for _, ch := range s {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune(".-_+", ch) {
			continue
		}
		return "other"
	}
	return s
}

// gaugeVecs returns the labeled gauges computed at scrape time.
func (r *Relay) gaugeVecs() []gaugeVec {
	return []gaugeVec{
		{
			name:   "relay_machine_streams_open",
			help:   "Open data streams (pipes) by machine.",
			labels: []string{"machine_id"},
			values: func() []labeled {
				counts, _ := r.hub.streamCounts()
				out := make([]labeled, 0, len(counts))
				for id, count := range counts {
					out = append(out, labeled{values: []string{id}, v: float64(count)})
				}
				return out
			},
		},
		{
			name:   "relay_user_streams_open",
			help:   "Open data streams (pipes) by machine, user and route.",
			labels: []string{"machine_id", "user_id", "route_id"},
			values: func() []labeled {
				counts := make(map[[3]string]float64)
				r.hub.mu.Lock()
				for p := range r.hub.pipes {
					counts[[3]string{p.machineID, p.userID, p.routeID}]++
				}
				r.hub.mu.Unlock()
				out := make([]labeled, 0, len(counts))
				for key, count := range counts {
					out = append(out, labeled{values: key[:], v: count})
				}
				return out
			},
		},
		{
			name:   "relay_machine_connected",
			help:   "Machines with an active control carrier.",
			labels: []string{"machine_id", "version", "os", "transport"},
			values: func() []labeled {
				r.hub.mu.Lock()
				defer r.hub.mu.Unlock()
				var out []labeled
				for id, ms := range r.hub.machines {
					c := ms.active
					if c == nil || c.hello == nil {
						continue
					}
					out = append(out, labeled{values: []string{
						id, metricLabel(c.hello.GetDaemonVersion()), metricLabel(c.hello.GetOs()), string(c.kind),
					}, v: 1})
				}
				return out
			},
		},
		{
			name:   "relay_machines_by_version",
			help:   "Online machines by daemon version, OS and transport of the control carrier.",
			labels: []string{"version", "os", "transport"},
			values: func() []labeled {
				counts := map[[3]string]float64{}
				r.hub.mu.Lock()
				for _, ms := range r.hub.machines {
					c := ms.active
					if c == nil || c.hello == nil {
						continue
					}
					counts[[3]string{metricLabel(c.hello.GetDaemonVersion()), metricLabel(c.hello.GetOs()), string(c.kind)}]++
				}
				r.hub.mu.Unlock()
				out := make([]labeled, 0, len(counts))
				for k, v := range counts {
					out = append(out, labeled{values: []string{k[0], k[1], k[2]}, v: v})
				}
				return out
			},
		},
	}
}
