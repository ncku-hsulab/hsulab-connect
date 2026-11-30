package relay

import (
	"encoding/json"
	"net/http"
	"time"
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
	return mux
}

func (r *Relay) metricsMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		r.metrics.write(w)
	})
	return mux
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
