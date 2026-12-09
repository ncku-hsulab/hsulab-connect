package relay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestPresenceHeartbeatWithoutTransitions: with nothing changing, every flush still posts an empty
// presence batch, which connect-api reads as the relay's heartbeat (relayHealthy). Before, stable
// connections produced no batch and the dashboard showed 「連線服務異常」 after a minute.
func TestPresenceHeartbeatWithoutTransitions(t *testing.T) {
	r := startRelay(t, nil)
	count := func() int {
		r.feed.mu.Lock()
		defer r.feed.mu.Unlock()
		return len(r.feed.posts["/internal/presence"])
	}
	before := count()
	r.uplink.flush(context.Background())
	r.uplink.flush(context.Background())
	if got := count() - before; got != 2 {
		t.Fatalf("presence posts %d, want 2 (one per flush)", got)
	}
	r.feed.mu.Lock()
	last := r.feed.posts["/internal/presence"][len(r.feed.posts["/internal/presence"])-1]
	r.feed.mu.Unlock()
	if string(last) != "[]" {
		t.Fatalf("empty heartbeat body %q, want []", last)
	}
}

// TestDaemonHelloReported: an activated daemon's version, OS and held policy version go to
// connect-api, so the dashboard shows the version and the applied state.
func TestDaemonHelloReported(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x74, r.pki.roots)
	mid := uuidOf(42)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-hello-00000"))
	// The daemon's own account of itself is a signed daemon_hello report (protocol v0.11.3); the relay forwards it.
	dm.send(t, mustSignReport(t, mach.key, mid, "daemon_hello", &controlv1.Hello{DaemonVersion: "v0.1.18", Os: "darwin", PolicyVersion: 1}))
	item := waitReport(t, r, "daemon_hello", func(it map[string]any) bool { return it["machineId"] == mid })
	if _, ok := item["daemonVersion"]; !ok {
		t.Fatalf("daemonVersion missing: %v", item)
	}
	if _, ok := item["policyVersion"]; !ok {
		t.Fatalf("policyVersion missing: %v", item)
	}
}

// TestEnrollmentBundleIsPolicyVersionOne: version 1 is published as the enrollment approval bundle;
// the relay reads its genesis instead of rejecting it (「policy item rejected」 at every enrolment).
func TestEnrollmentBundleIsPolicyVersionOne(t *testing.T) {
	mid := uuidOf(43)
	genesis := map[string]any{
		"type": "hsulab.machine-policy/1", "machineId": mid, "version": 1,
		"services": []any{map[string]any{"name": "web", "protocol": "HTTP", "port": 8080, "publicRoute": true}},
		"grants":   []any{},
	}
	raw, err := json.Marshal(map[string]any{"type": "hsulab.enrollment-approval/1", "genesis": genesis, "machineLink": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(map[string]any{"payload": base64.RawURLEncoding.EncodeToString(raw), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := parsePolicy(mid, env)
	if err != nil {
		t.Fatalf("bundle rejected: %v", err)
	}
	if rec.version != 1 || !rec.services["web"].publicRoute {
		t.Fatalf("genesis not read: version %d services %v", rec.version, rec.services)
	}
	if _, err := parsePolicy(uuidOf(44), env); err == nil {
		t.Fatal("a bundle for another machine must be rejected")
	}
}
