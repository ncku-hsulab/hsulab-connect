package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext/golden"
)

// TestMetricFamiliesMatchGolden scrapes /metrics and compares the families with deploy/metrics/connect-relay.txt, the list
// the Grafana dashboards and alert rules are checked against.
func TestMetricFamiliesMatchGolden(t *testing.T) {
	r := startRelay(t, nil)
	body := scrapeTrafficMetrics(t, r)
	golden.Check(t, "../../deploy/metrics/connect-relay.txt", promtext.FamilyNames(body))
	for _, want := range []string{
		`relay_admission_table_capacity 65536` + "\n",
		`relay_feed_connected `,
		`relay_uplink_queue_items{channel="presence"} `,
		`relay_build_info{protocol="`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape has no %q", want)
		}
	}
}

func TestFeedEndReason(t *testing.T) {
	var syntax json.SyntaxError
	for _, tc := range []struct {
		err  error
		want string
	}{
		{io.EOF, "rotated"},
		{&feedStatusError{status: 503}, "status"},
		{fmt.Errorf("decode: %w", &syntax), "decode"},
		{errors.New("connection reset"), "transport"},
	} {
		if got := feedEndReason(tc.err); got != tc.want {
			t.Errorf("feedEndReason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

// TestCarrierRTT: only the Pong of the last Ping counts, and the round trip is smoothed.
func TestCarrierRTT(t *testing.T) {
	c := &carrier{}
	now := time.Now()
	if _, ok := c.ponged(1, now); ok {
		t.Fatal("a Pong without a Ping counted")
	}
	c.pinged(1, now)
	if _, ok := c.ponged(2, now.Add(time.Millisecond)); ok {
		t.Fatal("a Pong for another nonce counted")
	}
	if rtt, ok := c.ponged(1, now.Add(80*time.Millisecond)); !ok || rtt != 80*time.Millisecond {
		t.Fatalf("rtt = %v, %v", rtt, ok)
	}
	if _, ok := c.ponged(1, now.Add(time.Second)); ok {
		t.Fatal("a repeated Pong counted twice")
	}
	c.pinged(2, now)
	c.ponged(2, now.Add(160*time.Millisecond))
	if got, _ := c.rtt(); got != 90*time.Millisecond {
		t.Fatalf("smoothed rtt = %v, want 90ms", got)
	}
}

// TestForgetMachineAndRoute: per-machine and per-route series go away with the machine or the route.
func TestForgetMachineAndRoute(t *testing.T) {
	m := newRelayMetrics()
	m.userBytes.Add(10, "m1", "u1", "r1", "requester_to_target")
	m.userBytes.Add(10, "m2", "u1", "r2", "requester_to_target")
	m.userOpened.Inc("m1", "u1", "", "KIND_SSH")
	m.machineSessions.Inc("m1")
	m.forgetMachine("m1")
	if m.userBytes.Value("m1", "u1", "r1", "requester_to_target") != 0 || m.userOpened.Value("m1", "u1", "", "KIND_SSH") != 0 ||
		m.machineSessions.Value("m1") != 0 {
		t.Fatal("series of the removed machine remain")
	}
	m.forgetRoute("r2")
	if m.userBytes.Value("m2", "u1", "r2", "requester_to_target") != 0 {
		t.Fatal("series of the detached route remain")
	}
}

func TestCloseReason(t *testing.T) {
	c := &carrier{}
	if got := closeReason(c, io.EOF); got != "peer_closed" {
		t.Fatalf("clean end = %q", got)
	}
	if got := closeReason(c, errors.New("reset")); got != "transport_error" {
		t.Fatalf("error = %q", got)
	}
	c.markClose("idle_timeout")
	c.markClose("goodbye_revoked")
	if got := closeReason(c, io.EOF); got != "idle_timeout" {
		t.Fatalf("recorded reason = %q, want the first", got)
	}
}
