package relay

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// counter is an unlabelled monotonic counter.
type counter struct {
	name, help string
	v          atomic.Uint64
}

// Add increases the counter.
func (c *counter) Add(n uint64) { c.v.Add(n) }

// counterVec is a counter family with one label.
type counterVec struct {
	name, help, label string
	mu                sync.Mutex
	vals              map[string]*atomic.Uint64
}

func newCounterVec(name, help, label string) *counterVec {
	return &counterVec{name: name, help: help, label: label, vals: make(map[string]*atomic.Uint64)}
}

// Inc increases the series for value by one.
func (c *counterVec) Inc(value string) { c.Add(value, 1) }

// Add increases the series for value by n.
func (c *counterVec) Add(value string, n uint64) {
	c.mu.Lock()
	v, ok := c.vals[value]
	if !ok {
		v = new(atomic.Uint64)
		c.vals[value] = v
	}
	c.mu.Unlock()
	v.Add(n)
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

// gaugeVec is a labelled gauge family computed at scrape time.
type gaugeVec struct {
	name, help string
	labels     []string
	values     func() []labelled
}

// labelled is one series of a gaugeVec: label values in the family's label order.
type labelled struct {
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
			pairs := make([]string, len(g.labels))
			for i, l := range g.labels {
				v := ""
				if i < len(s.values) {
					v = s.values[i]
				}
				pairs[i] = fmt.Sprintf("%s=%q", l, strings.ReplaceAll(v, `"`, ""))
			}
			fmt.Fprintf(w, "%s{%s} %g\n", g.name, strings.Join(pairs, ","), s.v)
		}
	}
}

func writeCounter(w io.Writer, c *counter) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", c.name, c.help, c.name, c.name, c.v.Load())
}

func writeCounterVec(w io.Writer, c *counterVec) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	c.mu.Lock()
	keys := make([]string, 0, len(c.vals))
	for k := range c.vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s{%s=%q} %d\n", c.name, c.label, strings.ReplaceAll(k, `"`, ""), c.vals[k].Load())
	}
	c.mu.Unlock()
}

// Inc increases the counter by one.
func (c *counter) Inc() { c.Add(1) }
