package relay

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
)

// counter is an unlabeled monotonic counter.
type counter struct {
	name, help string
	v          atomic.Uint64
}

// Add increases the counter.
func (c *counter) Add(n uint64) { c.v.Add(n) }

// counterVec is a counter family with up to four labels.
type counterVec struct {
	name, help string
	labels     []string
	mu         sync.Mutex
	vals       map[[4]string]*atomic.Uint64
}

func newCounterVec(name, help string, labels ...string) *counterVec {
	return &counterVec{name: name, help: help, labels: labels, vals: make(map[[4]string]*atomic.Uint64)}
}

// Inc increases a single-label series by one.
func (c *counterVec) Inc(value string) { c.series([4]string{value}).Add(1) }

func (c *counterVec) series(key [4]string) *atomic.Uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.vals[key]
	if v == nil {
		v = new(atomic.Uint64)
		c.vals[key] = v
	}
	return v
}

// gauge is computed at scrape time.
type gauge struct {
	name, help string
	value      func() float64
}

// relayMetrics is every metric family the relay exposes at /metrics.
type relayMetrics struct {
	sessionsAdmitted *counterVec
	handshakeFail    *counterVec
	goodbyes         *counterVec
	refused          *counterVec
	opened           *counterVec
	browserStreams   *counterVec
	bytes            *counterVec
	userOpened       *counterVec
	userBytes        *counterVec
	replacements     *counter
	migrations       *counter
	cut              *counter
	feedItems        *counterVec
	feedErrors       *counter
	policyResults    *counterVec
	samples          *counter
	uplinkFailures   *counterVec
	uplinkDropped    *counter
	controlMessages  *counterVec
	auditDropped     *counter
	gauges           []gauge
	gaugeVecs        []gaugeVec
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

func newRelayMetrics() *relayMetrics {
	return &relayMetrics{
		sessionsAdmitted: newCounterVec("relay_sessions_admitted_total", "Sessions admitted after Hello, by transport.", "transport"),
		handshakeFail:    newCounterVec("relay_handshake_failures_total", "Sessions refused before admission, by reason.", "reason"),
		goodbyes:         newCounterVec("relay_goodbye_total", "Goodbye messages sent, by reason.", "reason"),
		refused:          newCounterVec("relay_streams_refused_total", "Data streams refused without data, by reason.", "reason"),
		opened:           newCounterVec("relay_streams_opened_total", "Data streams spliced to a target, by kind.", "kind"),
		browserStreams:   newCounterVec("relay_browser_streams_total", "Browser endpoint streams, by result: opened or the refusal code.", "result"),
		bytes:            newCounterVec("relay_bytes_total", "Bytes copied by splices, by direction.", "direction"),
		userOpened:       newCounterVec("relay_user_streams_opened_total", "Data streams spliced to a target, by machine, user, route and kind.", "machine_id", "user_id", "route_id", "kind"),
		userBytes:        newCounterVec("relay_user_bytes_total", "Bytes copied by splices, by machine, user, route and direction.", "machine_id", "user_id", "route_id", "direction"),
		replacements:     &counter{name: "relay_session_replacements_total", help: "Sessions replaced by a different path ID (flagged in audit)."},
		migrations:       &counter{name: "relay_session_migrations_total", help: "Control stream migrations to another carrier."},
		cut:              &counter{name: "relay_streams_cut_total", help: "Open data streams closed by revocation or disconnect."},
		feedItems:        newCounterVec("relay_feed_items_total", "Feed items applied, by kind.", "kind"),
		feedErrors:       &counter{name: "relay_feed_errors_total", help: "Feed disconnects and rejected items."},
		policyResults:    newCounterVec("relay_policy_results_total", "PolicyResult messages, by outcome.", "outcome"),
		samples:          &counter{name: "relay_metrics_samples_total", help: "Metrics samples received from daemons."},
		uplinkFailures:   newCounterVec("relay_uplink_failures_total", "Failed batch posts to connect-api, by channel.", "channel"),
		uplinkDropped:    &counter{name: "relay_uplink_dropped_total", help: "Queued uplink items dropped at the queue limit."},
		controlMessages:  newCounterVec("relay_control_messages_total", "Control frames received from daemons and CLIs, by message type.", "type"),
		auditDropped:     &counter{name: "relay_audit_dropped_total", help: "Audit events dropped at the uplink queue limit (also logged)."},
	}
}

// writeMetrics writes all families in Prometheus text format.
func (m *relayMetrics) write(w io.Writer) {
	writeCounterVec(w, m.sessionsAdmitted)
	writeCounterVec(w, m.handshakeFail)
	writeCounterVec(w, m.goodbyes)
	writeCounterVec(w, m.refused)
	writeCounterVec(w, m.opened)
	writeCounterVec(w, m.browserStreams)
	writeCounterVec(w, m.bytes)
	writeCounterVec(w, m.userOpened)
	writeCounterVec(w, m.userBytes)
	writeCounter(w, m.replacements)
	writeCounter(w, m.migrations)
	writeCounter(w, m.cut)
	writeCounterVec(w, m.feedItems)
	writeCounter(w, m.feedErrors)
	writeCounterVec(w, m.policyResults)
	writeCounter(w, m.samples)
	writeCounterVec(w, m.uplinkFailures)
	writeCounter(w, m.uplinkDropped)
	writeCounterVec(w, m.controlMessages)
	writeCounter(w, m.auditDropped)
	for _, g := range m.gauges {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, g.value())
	}
	for _, g := range m.gaugeVecs {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", g.name, g.help, g.name)
		for _, s := range g.values() {
			fmt.Fprintf(w, "%s{%s} %g\n", g.name, formatLabels(g.labels, s.values), s.v)
		}
	}
}

func writeCounter(w io.Writer, c *counter) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", c.name, c.help, c.name, c.name, c.v.Load())
}

func writeCounterVec(w io.Writer, c *counterVec) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	c.mu.Lock()
	type series struct {
		key   [4]string
		value *atomic.Uint64
	}
	samples := make([]series, 0, len(c.vals))
	for k, v := range c.vals {
		samples = append(samples, series{key: k, value: v})
	}
	c.mu.Unlock()
	slices.SortFunc(samples, func(a, b series) int {
		return slices.Compare(a.key[:], b.key[:])
	})
	for _, sample := range samples {
		fmt.Fprintf(w, "%s{%s} %d\n", c.name, formatLabels(c.labels, sample.key[:]), sample.value.Load())
	}
}

func formatLabels(names, values []string) string {
	var pairs []string
	for i, name := range names {
		pairs = append(pairs, name+"="+promtext.QuoteLabel(values[i]))
	}
	return strings.Join(pairs, ",")
}

// Inc increases the counter by one.
func (c *counter) Inc() { c.Add(1) }
