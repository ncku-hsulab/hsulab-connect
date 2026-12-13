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
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/transportserver"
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
	mux.HandleFunc("GET /internal/mesh-network/live", r.handleMeshLive)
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

// registerGauges adds the families computed at scrape time.
func (r *Relay) registerGauges() {
	m := &r.metrics.reg
	adm := r.adm.Stats()
	m.Register(
		promtext.NewGauge("relay_machines_online", "Machines with an active control stream.", func() float64 {
			_, _, online := r.hub.carrierCounts()
			return float64(online)
		}),
		promtext.NewGauge("relay_daemon_carriers", "Daemon transport sessions (carriers) currently admitted.", func() float64 {
			daemons, _, _ := r.hub.carrierCounts()
			return float64(daemons)
		}),
		promtext.NewGauge("relay_cli_carriers", "CLI transport sessions currently admitted.", func() float64 {
			_, clis, _ := r.hub.carrierCounts()
			return float64(clis)
		}),
		promtext.NewGauge("relay_streams_open", "Open data streams (pipes) across all machines.", func() float64 {
			_, total := r.hub.streamCounts()
			return float64(total)
		}),
		promtext.NewGauge("relay_browser_streams_open", "Open browser terminal streams.", func() float64 {
			return float64(r.hub.browserStreams())
		}),
		promtext.NewGauge("relay_tunnel_pending", "WebSocket tunnel connections still in their inner TLS handshake.", func() float64 {
			if r.tunnelPending == nil {
				return 0
			}
			return float64(r.tunnelPending.count())
		}),
		promtext.NewGauge("relay_feed_seq", "Last applied connect-api feed sequence number.", func() float64 {
			return float64(r.dir.lastFeedSeq())
		}),
		promtext.NewGauge("relay_feed_connected", "1 while the feed from connect-api is connected.", func() float64 {
			return boolFloat(r.feedConnected.Load())
		}),
		promtext.NewGauge("relay_feed_last_item_timestamp_seconds", "When the relay last applied a feed item (Unix time, 0: none since start).", func() float64 {
			return float64(r.feedLastItem.Load())
		}),
		promtext.NewGauge("relay_snapshot_items", "Items applied from the last snapshot.", func() float64 {
			return float64(r.snapshotItems.Load())
		}),
		promtext.NewGaugeVec("relay_access_changes_in_force", "Access changes the relay holds in force, by change kind.", func() []promtext.Sample {
			counts := r.dir.changeCounts()
			out := make([]promtext.Sample, 0, len(counts))
			for kind, n := range counts {
				out = append(out, promtext.Sample{Values: []string{kind}, V: float64(n)})
			}
			return out
		}, "kind"),
		promtext.NewGaugeVec("relay_uplink_queue_items", "Items waiting in the uplink queues to connect-api, by channel.", func() []promtext.Sample {
			presence, audit, reports := r.uplink.queueLengths()
			return []promtext.Sample{
				{Values: []string{"presence"}, V: float64(presence)},
				{Values: []string{"audit"}, V: float64(audit)},
				{Values: []string{"reports"}, V: float64(reports)},
			}
		}, "channel"),
		promtext.NewCounterFunc("relay_admission_total", "New connections checked by the handshake guard, by result: admitted, rate_limited (F2), penalized (F7) or unverified (QUIC address not proven).", func() []promtext.Sample {
			return []promtext.Sample{
				{Values: []string{"admitted"}, V: float64(adm.Admitted.Load())},
				{Values: []string{"rate_limited"}, V: float64(adm.RateLimited.Load())},
				{Values: []string{"penalized"}, V: float64(adm.Penalized.Load())},
				{Values: []string{"unverified"}, V: float64(adm.Unverified.Load())},
			}
		}, "result"),
		promtext.NewCounterFunc("relay_admission_penalties_total", "Failed handshakes that blocked a source, and unknown keys blocked from a source (F7), by scope.", func() []promtext.Sample {
			return []promtext.Sample{
				{Values: []string{"source"}, V: float64(adm.SourcePenalties.Load())},
				{Values: []string{"key"}, V: float64(adm.KeyPenalties.Load())},
			}
		}, "scope"),
		promtext.NewCounterFunc("relay_admission_evictions_total", "Admission entries evicted because the table was full.", func() []promtext.Sample {
			return []promtext.Sample{{V: float64(adm.Evictions.Load())}}
		}),
		promtext.NewGauge("relay_admission_table_entries", "Sources and (source, key) penalties the handshake guard tracks.", func() float64 {
			return float64(r.adm.Tracked())
		}),
		promtext.NewGauge("relay_admission_table_capacity", "The most entries the handshake guard tracks (least recently used are evicted).", func() float64 {
			return float64(transportserver.Capacity())
		}),
		promtext.NewCounterFunc("relay_quic_retries_total", "QUIC Retry packets sent to prove a source address before any TLS work (F2).", func() []promtext.Sample {
			return []promtext.Sample{{V: float64(adm.QUICRetries.Load())}}
		}),
		promtext.BuildInfo("relay_build_info", "Build of the running relay: Connect protocol module version and VCS revision."),
	)
	r.registerGaugeVecs()
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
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

// registerGaugeVecs adds the per-machine families computed at scrape time.
func (r *Relay) registerGaugeVecs() {
	for _, g := range []gaugeVec{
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
		{
			name:   "relay_machine_carriers",
			help:   "Daemon transport sessions of each machine, by transport (an extra carrier is a standby path or a migration).",
			labels: []string{"machine_id", "transport"},
			values: func() []labeled {
				counts := map[[2]string]float64{}
				r.hub.mu.Lock()
				for id, ms := range r.hub.machines {
					for c := range ms.carriers {
						counts[[2]string{id, string(c.kind)}]++
					}
				}
				r.hub.mu.Unlock()
				out := make([]labeled, 0, len(counts))
				for k, v := range counts {
					out = append(out, labeled{values: []string{k[0], k[1]}, v: v})
				}
				return out
			},
		},
		{
			name:   "relay_machine_rtt_seconds",
			help:   "Smoothed control Ping round trip of each online machine's active carrier.",
			labels: []string{"machine_id"},
			values: func() []labeled {
				r.hub.mu.Lock()
				defer r.hub.mu.Unlock()
				var out []labeled
				for id, ms := range r.hub.machines {
					if c := ms.active; c != nil {
						if rtt, ok := c.rtt(); ok {
							out = append(out, labeled{values: []string{id}, v: rtt.Seconds()})
						}
					}
				}
				return out
			},
		},
	} {
		r.metrics.reg.Register(promtext.NewGaugeVec(g.name, g.help, g.read, g.labels...))
	}
}

// gaugeVec is a labeled gauge family computed at scrape time.
type gaugeVec struct {
	name, help string
	labels     []string
	values     func() []labeled
}

// labeled is one series of a gaugeVec: label values in the family's label order.
type labeled struct {
	values []string
	v      float64
}

func (g gaugeVec) read() []promtext.Sample {
	series := g.values()
	out := make([]promtext.Sample, 0, len(series))
	for _, s := range series {
		out = append(out, promtext.Sample{Values: s.values, V: s.v})
	}
	return out
}
