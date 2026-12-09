package relay

import (
	"io"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
)

// Metric primitives live in promtext, shared with connect-api.
type (
	counter    = promtext.Counter
	counterVec = promtext.CounterVec
)

// RTT buckets (seconds) of the relay ↔ daemon control ping.
var rttBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5}

// Stream duration buckets (seconds): a short forward up to a day-long SSH session.
var streamDurationBuckets = []float64{1, 10, 60, 300, 1800, 3600, 14400, 86400}

// Rate-limit drops (PROTOCOL.md 12.21). Each is a stable label of relay_limit_drops_total.
const (
	limitPendingHeaders = "pending_headers" // F1: more than maxPendingHeaders streams wait for their header
	limitSampleFields   = "sample_fields"   // F3: GPUs, disks or interfaces over the per-sample bounds
	limitReportSize     = "report_size"     // F4: one report above maxReportItemBytes
	limitReportsPerMach = "machine_reports" // F4: a machine already holds maxQueuedReportsPerMachine
	limitUplinkQueue    = "uplink_queue"    // F4: a queue at uplinkQueueLimit dropped its oldest item
	limitControlRate    = "control_rate"    // F5: control messages over the per-carrier bucket
	limitGrantNotice    = "grant_notice"    // F5: a grant notice repeated or over its owner's rate
	limitBrowserPending = "browser_pending" // F8: browser connections over the pending bounds
)

// Handshake admission (F2, F7) is counted by transportserver.Admission itself and exposed as relay_admission_total.

// relayMetrics is every metric family the relay exposes at /metrics.
type relayMetrics struct {
	reg promtext.Registry

	sessionsAdmitted *counterVec
	handshakeFail    *counterVec
	tunnelHandshakes *counterVec
	goodbyes         *counterVec
	carrierCloses    *counterVec
	machineSessions  *counterVec
	refused          *counterVec
	opened           *counterVec
	browserStreams   *counterVec
	bytes            *counterVec
	userOpened       *counterVec
	userBytes        *counterVec
	replacements     *counter
	migrations       *counter
	cut              *counterVec
	streamDuration   *promtext.HistogramVec
	feedItems        *counterVec
	feedDisconnects  *counterVec
	feedItemErrors   *counterVec
	snapshotLoads    *counterVec
	accessChanges    *counterVec
	policyResults    *counterVec
	samples          *counter
	uplinkFailures   *counterVec
	uplinkDropped    *counterVec
	controlMessages  *counterVec
	controlThrottled *counterVec
	limitDrops       *counterVec
	controlRTT       *promtext.HistogramVec
}

func newRelayMetrics() *relayMetrics {
	m := &relayMetrics{
		sessionsAdmitted: promtext.NewCounterVec("relay_sessions_admitted_total", "Sessions admitted after Hello, by role (daemon or cli) and transport.", "role", "transport"),
		handshakeFail:    promtext.NewCounterVec("relay_handshake_failures_total", "Sessions refused before admission, by reason.", "reason"),
		tunnelHandshakes: promtext.NewCounterVec("relay_tunnel_handshakes_total", "WebSocket tunnel upgrades, by result: opened or the refusal (admission, pending, upgrade, timeout, inner_tls, identity).", "result"),
		goodbyes:         promtext.NewCounterVec("relay_goodbye_total", "Goodbye messages sent to admitted sessions, by reason.", "reason"),
		carrierCloses:    promtext.NewCounterVec("relay_carrier_closes_total", "Admitted sessions that ended, by role and reason (goodbye_<code>, idle_timeout, drained, peer_closed, transport_error).", "role", "reason"),
		machineSessions:  promtext.NewCounterVec("relay_machine_sessions_total", "Daemon sessions admitted, by machine: reconnect hot spots. Removed with the machine.", "machine_id"),
		refused:          promtext.NewCounterVec("relay_streams_refused_total", "Data streams and reports refused without data, by reason.", "reason"),
		opened:           promtext.NewCounterVec("relay_streams_opened_total", "Data streams spliced to a target, by kind.", "kind"),
		browserStreams:   promtext.NewCounterVec("relay_browser_streams_total", "Browser endpoint streams, by result: opened or the refusal code.", "result"),
		bytes:            promtext.NewCounterVec("relay_bytes_total", "Bytes copied by splices, by direction.", "direction"),
		userOpened:       promtext.NewCounterVec("relay_user_streams_opened_total", "Data streams spliced to a target, by machine, user, route and kind.", "machine_id", "user_id", "route_id", "kind"),
		userBytes:        promtext.NewCounterVec("relay_user_bytes_total", "Bytes copied by splices, by machine, user, route and direction.", "machine_id", "user_id", "route_id", "direction"),
		replacements:     promtext.NewCounter("relay_session_replacements_total", "Sessions replaced by a different path ID (flagged in audit)."),
		migrations:       promtext.NewCounter("relay_session_migrations_total", "Control stream migrations to another carrier."),
		cut:              promtext.NewCounterVec("relay_streams_cut_total", "Open data streams the relay ended, by reason (revoked, reduced, removed, user_disabled, carrier_closed, route_detached).", "reason"),
		streamDuration:   promtext.NewHistogramVec("relay_stream_duration_seconds", "How long spliced data streams stayed open, by kind.", streamDurationBuckets, "kind"),
		feedItems:        promtext.NewCounterVec("relay_feed_items_total", "Feed items applied, by kind.", "kind"),
		feedDisconnects:  promtext.NewCounterVec("relay_feed_disconnects_total", "Feed connection ends, by reason: rotated (the planned reconnect), status, transport or decode.", "reason"),
		feedItemErrors:   promtext.NewCounterVec("relay_feed_item_errors_total", "Feed and snapshot items the relay could not apply, by kind and code.", "kind", "code"),
		snapshotLoads:    promtext.NewCounterVec("relay_snapshot_loads_total", "Snapshot loads at start, by result (ok or a code).", "result"),
		accessChanges:    promtext.NewCounterVec("relay_access_changes_total", "Access-change feed items, by change kind and action (applied or cleared).", "kind", "action"),
		policyResults:    promtext.NewCounterVec("relay_policy_results_total", "PolicyResult reports from daemons, by outcome and error code (at most 64 series).", "outcome", "code").Limit(64),
		samples:          promtext.NewCounter("relay_metrics_samples_total", "Metrics samples received from daemons."),
		uplinkFailures:   promtext.NewCounterVec("relay_uplink_failures_total", "Failed batch posts to connect-api, by channel.", "channel"),
		uplinkDropped:    promtext.NewCounterVec("relay_uplink_dropped_total", "Uplink items dropped before connect-api accepted them, by channel (presence, audit, reports).", "channel"),
		controlMessages:  promtext.NewCounterVec("relay_control_messages_total", "Control frames received from daemons and CLIs, by message type.", "type"),
		controlThrottled: promtext.NewCounterVec("relay_control_throttled_total", "Control frames dropped by the per-session rate limit (20/s, burst 100), by message type.", "type"),
		limitDrops:       promtext.NewCounterVec("relay_limit_drops_total", "Work refused or dropped by a resource limit (PROTOCOL.md 12.21), by limit.", "limit"),
		controlRTT:       promtext.NewHistogramVec("relay_control_rtt_seconds", "Round trip of the relay's control Ping to Pong, by transport of the control carrier.", rttBuckets, "transport"),
	}
	m.reg.Register(m.sessionsAdmitted, m.handshakeFail, m.tunnelHandshakes, m.goodbyes, m.carrierCloses, m.machineSessions, m.refused,
		m.opened, m.browserStreams, m.bytes, m.userOpened, m.userBytes, m.replacements, m.migrations, m.cut,
		m.streamDuration, m.feedItems, m.feedDisconnects, m.feedItemErrors, m.snapshotLoads, m.accessChanges,
		m.policyResults, m.samples, m.uplinkFailures, m.uplinkDropped, m.controlMessages, m.controlThrottled,
		m.limitDrops, m.controlRTT)
	return m
}

// write writes all families in Prometheus text format.
func (m *relayMetrics) write(w io.Writer) { m.reg.Write(w) }

// forgetMachine removes the per-machine series of a removed machine, so they do not stay until the relay restarts.
func (m *relayMetrics) forgetMachine(machineID string) {
	byMachine := func(v []string) bool { return v[0] == machineID }
	m.userOpened.Delete(byMachine)
	m.userBytes.Delete(byMachine)
	m.machineSessions.Delete(byMachine)
}

// forgetRoute removes the per-route series of a detached route.
func (m *relayMetrics) forgetRoute(routeID string) {
	byRoute := func(v []string) bool { return v[2] == routeID }
	m.userOpened.Delete(byRoute)
	m.userBytes.Delete(byRoute)
}
