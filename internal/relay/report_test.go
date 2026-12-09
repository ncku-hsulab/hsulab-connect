package relay

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// postedReports returns every item the relay has posted to /internal/reports, after one flush.
func postedReports(t *testing.T, r *testRelay) []map[string]any {
	t.Helper()
	r.uplink.flush(context.Background())
	r.feed.mu.Lock()
	bodies := append([][]byte(nil), r.feed.posts["/internal/reports"]...)
	r.feed.mu.Unlock()
	var out []map[string]any
	for _, body := range bodies {
		var items []map[string]any
		if err := json.Unmarshal(body, &items); err != nil {
			t.Fatalf("report batch: %v", err)
		}
		out = append(out, items...)
	}
	return out
}

// TestReportFrameIsStoredWithItsConnectionMachine: a plain report frame from a daemon is forwarded as a typed item of
// that machine. The machine ID comes from the authenticated connection, not from the frame.
func TestReportFrameIsStoredWithItsConnectionMachine(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x75, r.pki.roots)
	mid := uuidOf(44)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-report-00001"))
	hash := strings.Repeat("b", 64)
	dm.send(t, reportFrame(t, &controlv1.Inventory{Hash: hash, CpuModel: "Test CPU", CpuCores: 4}))
	item := waitReport(t, r, "inventory", func(it map[string]any) bool { return it["machineId"] == mid })
	if item["hash"] != hash {
		t.Fatalf("inventory hash %v, want %s", item["hash"], hash)
	}
}

// TestHelloReportFromAnotherMachineIsRefused: a Hello report must name the machine whose connection carries it. A Hello
// that names another machine is dropped; the next frame on the same stream proves the drop happened in order.
func TestHelloReportFromAnotherMachineIsRefused(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x76, r.pki.roots)
	mid := uuidOf(45)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-report-00002"))
	dm.send(t, reportFrame(t, &controlv1.Hello{MachineId: uuidOf(99), DaemonVersion: "v9.9.9", Os: "darwin", PolicyVersion: 7}))
	barrier := strings.Repeat("c", 64)
	dm.send(t, reportFrame(t, &controlv1.Inventory{Hash: barrier}))
	waitReport(t, r, "inventory", func(it map[string]any) bool { return it["hash"] == barrier })
	for _, it := range postedReports(t, r) {
		if it["type"] == "daemon_hello" {
			t.Fatalf("a Hello for another machine was stored: %v", it)
		}
	}
}

// TestReportWithoutMachineIdentityIsRefused: a carrier with no machine identity (a CLI, or a daemon before attach) never
// produces a report item, whatever the frame.
func TestReportWithoutMachineIdentityIsRefused(t *testing.T) {
	r := startRelay(t, nil)
	env := reportFrame(t, &controlv1.Inventory{Hash: strings.Repeat("d", 64)})
	r.handleReport(&carrier{client: clientCLI}, env)
	r.handleReport(&carrier{client: clientDaemon}, env)
	r.uplinkMu.Lock()
	queued := len(r.uplink.reportQ)
	r.uplinkMu.Unlock()
	if queued != 0 {
		t.Fatalf("%d report items queued for carriers without a machine identity", queued)
	}
}
