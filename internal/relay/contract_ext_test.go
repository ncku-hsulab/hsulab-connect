package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// waitReport flushes the uplink until a posted report of the given type matches, and returns it.
// Reports are read from what the fake feed received, so the test does not depend on the flush timer.
func waitReport(t *testing.T, r *testRelay, typ string, match func(map[string]any) bool) map[string]any {
	t.Helper()
	var found map[string]any
	waitFor(t, 10*time.Second, "report "+typ, func() bool {
		r.uplink.flush(context.Background())
		r.feed.mu.Lock()
		bodies := append([][]byte(nil), r.feed.posts["/internal/reports"]...)
		r.feed.mu.Unlock()
		for _, body := range bodies {
			var items []map[string]any
			if json.Unmarshal(body, &items) != nil {
				continue
			}
			for _, raw := range items {
				if raw["type"] == typ && match(raw) {
					found = raw
					return true
				}
			}
		}
		return false
	})
	return found
}

// TestLocalAccountsReportedAsFullList checks the account ledger report, including the optional home
// size and an empty list, which is sent as an empty array.
func TestLocalAccountsReportedAsFullList(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x71, r.pki.roots)
	mid := uuidOf(40)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-acct-000000"))

	home := uint64(4096)
	dm.send(t, reportFrame(t, &controlv1.LocalAccounts{
		Accounts: []*controlv1.LocalAccount{
			{Username: "alice", ForUserId: ownerA, CreatedAt: timestamppb.New(time.Unix(1700000000, 0)), HomeBytes: &home, Groups: []string{"hsulab"}},
			{Username: "bob", ForUserId: ownerB, CreatedAt: timestamppb.New(time.Unix(1700000060, 0))},
		},
	}))
	item := waitReport(t, r, "local_accounts", func(it map[string]any) bool {
		accs, ok := it["accounts"].([]any)
		return it["machineId"] == mid && ok && len(accs) == 2
	})
	accs := item["accounts"].([]any)
	alice := accs[0].(map[string]any)
	if alice["username"] != "alice" || alice["forUserId"] != ownerA || alice["createdAt"] != "2023-11-14T22:13:20Z" ||
		alice["homeBytes"] != float64(4096) {
		t.Fatalf("alice reported as %v", alice)
	}
	if g, ok := alice["groups"].([]any); !ok || len(g) != 1 || g[0] != "hsulab" {
		t.Fatalf("alice groups = %v", alice["groups"])
	}
	bob := accs[1].(map[string]any)
	if _, ok := bob["homeBytes"]; ok {
		t.Fatalf("bob has homeBytes without a measurement: %v", bob)
	}
	if g, ok := bob["groups"].([]any); !ok || len(g) != 0 {
		t.Fatalf("bob groups = %v, want an empty array", bob["groups"])
	}

	dm.send(t, reportFrame(t, &controlv1.LocalAccounts{}))
	waitReport(t, r, "local_accounts", func(it map[string]any) bool {
		accs, ok := it["accounts"].([]any)
		return it["machineId"] == mid && ok && len(accs) == 0
	})
}

// TestSshdStatusForwarded checks the sshd_status report: both flags and the account presence list.
func TestSshdStatusForwarded(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x74, r.pki.roots)
	mid := uuidOf(42)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-sshd-000000"))

	dm.send(t, reportFrame(t, &controlv1.SshdStatus{
		Listening: false, HostKeys: true,
		Accounts: []*controlv1.SshAccountPresence{{Username: "alice", Exists: true}, {Username: "bob"}, {Username: "daemon", Exists: true, System: true}},
	}))
	item := waitReport(t, r, "sshd_status", func(it map[string]any) bool { return it["machineId"] == mid })
	if item["listening"] != false || item["hostKeys"] != true {
		t.Fatalf("flags = %v", item)
	}
	accs, ok := item["accounts"].([]any)
	if !ok || len(accs) != 3 {
		t.Fatalf("accounts = %v", item["accounts"])
	}
	if a := accs[0].(map[string]any); a["username"] != "alice" || a["exists"] != true || a["system"] != false {
		t.Fatalf("alice = %v", a)
	}
	if a := accs[2].(map[string]any); a["system"] != true {
		t.Fatalf("daemon = %v", a)
	}
}

// TestSessionReportedWhenForwardStreamEnds checks the session report of a spliced FORWARD stream:
// its kind, service, requester, and byte counts per direction.
func TestSessionReportedWhenForwardStreamEnds(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x72, r.pki.roots)
	cli := newClientIdentity(t, 0x73, r.pki.roots)
	mid := uuidOf(41)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-sess-000000"), forwardService("svc", 8889))
	acceptTargetStreams(t, dm.sess, echo)
	cliSess, _ := setupCLI(t, r, cli, ownerA)

	payload := bytes.Repeat([]byte("s"), 100000)
	s := openForward(t, cliSess, mid, "svc", "", 8889)
	if _, err := s.Write(payload); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, s, len(payload), 10*time.Second); !bytes.Equal(got, payload) {
		t.Fatal("echo mismatch")
	}
	labels := fmt.Sprintf(`machine_id="%s",user_id="%s",route_id=""`, mid, ownerA)
	checkActive := func(want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		r.internalMux().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/metrics/active-users", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("active user response = %d %q, want %q", rec.Code, rec.Body.String(), want)
		}
	}
	machineGauge := fmt.Sprintf("relay_machine_streams_open{machine_id=%q}", mid)
	userGauge := "relay_user_streams_open{" + labels + "}"
	opened := fmt.Sprintf("relay_user_streams_opened_total{%s,kind=%q} 1\n", labels, controlv1.StreamHeader_KIND_FORWARD.String())
	counters := []string{opened}
	for _, direction := range []string{"requester_to_target", "target_to_requester"} {
		counters = append(counters,
			fmt.Sprintf("relay_bytes_total{direction=%q} %d\n", direction, len(payload)),
			fmt.Sprintf("relay_user_bytes_total{%s,direction=%q} %d\n", labels, direction, len(payload)))
	}
	waitFor(t, 5*time.Second, "live byte counters", func() bool {
		body := scrapeTrafficMetrics(t, r)
		for _, line := range counters {
			if !strings.Contains(body, line) {
				return false
			}
		}
		return true
	})
	body := scrapeTrafficMetrics(t, r)
	for _, line := range []string{
		"# TYPE relay_machine_streams_open gauge\n", "# TYPE relay_user_streams_open gauge\n",
		"# TYPE relay_user_bytes_total counter\n", "# TYPE relay_user_streams_opened_total counter\n",
		machineGauge + " 1\n", userGauge + " 1\n",
	} {
		if !strings.Contains(body, line) {
			t.Errorf("open pipe metrics missing %q", line)
		}
	}
	checkActive(fmt.Sprintf("[%q]\n", ownerA))
	_ = s.Close()

	item := waitReport(t, r, "session", func(it map[string]any) bool { return it["machineId"] == mid })
	if id, _ := item["sessionId"].(string); id == "" {
		t.Fatalf("sessionId missing: %v", item)
	}
	checks := map[string]any{
		"kind": "FORWARD", "service": "svc", "userId": ownerA, "deviceKeyId": cli.keyID, "grantId": "",
		"bytesIn": float64(len(payload)), "bytesOut": float64(len(payload)),
	}
	for k, want := range checks {
		if item[k] != want {
			t.Errorf("session %s = %v, want %v", k, item[k], want)
		}
	}
	if _, err := time.Parse(time.RFC3339, item["startedAt"].(string)); err != nil {
		t.Errorf("startedAt: %v", err)
	}
	checkActive("[]\n")
	body = scrapeTrafficMetrics(t, r)
	if strings.Contains(body, userGauge) || strings.Contains(body, machineGauge) {
		t.Error("closed pipe still has a gauge series")
	}
	for _, line := range counters {
		if !strings.Contains(body, line) {
			t.Errorf("closed pipe metrics missing %q", line)
		}
	}
}

func scrapeTrafficMetrics(t *testing.T, r *testRelay) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.MetricsAddr().String()+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/plain; version=0.0.4" {
		t.Fatalf("unexpected scrape response: %s, %s", resp.Status, resp.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// TestSessionKindMapping checks which stream kinds are reported and under which name.
func TestSessionKindMapping(t *testing.T) {
	cases := map[string]string{"FORWARD": "FORWARD", "SSH": "SSH", "ROUTE": "ROUTE", "UDP": ""}
	kinds := map[string]controlv1.StreamHeader_Kind{
		"FORWARD": controlv1.StreamHeader_KIND_FORWARD,
		"SSH":     controlv1.StreamHeader_KIND_SSH,
		"ROUTE":   controlv1.StreamHeader_KIND_HTTP_ROUTE,
		"UDP":     controlv1.StreamHeader_KIND_UDP,
	}
	for name, kind := range kinds {
		got, ok := sessionKind(kind)
		if want := cases[name]; (want != "") != ok || got != want {
			t.Errorf("sessionKind(%s) = %q, %v", name, got, ok)
		}
	}
}

// TestMachineSettingsOnWelcomeAndChange checks the default on Welcome, the push of a changed setting
// to an online machine, and that the stored setting is sent again on the next Welcome.
func TestMachineSettingsOnWelcomeAndChange(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x74, r.pki.roots)
	mid := uuidOf(42)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-set-000000000"))
	settings := func(want bool) func(*controlv1.Envelope) bool {
		return func(e *controlv1.Envelope) bool {
			return e.GetMachineSettings() != nil && e.GetMachineSettings().GetAutoUpdate() == want
		}
	}
	if dm.in.wait(3*time.Second, settings(true)) == nil {
		t.Fatal("no default auto-update setting on Welcome")
	}

	seq := r.feed.add("machine_settings", mid, map[string]any{"autoUpdate": false})
	if dm.in.wait(3*time.Second, settings(false)) == nil {
		t.Fatal("changed setting was not pushed to the online machine")
	}
	waitFor(t, 3*time.Second, "settings applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	if r.dir.autoUpdateOf(mid) {
		t.Fatal("stored setting is still on")
	}

	sess := mach.dial(t, r, transport.KindQUIC)
	in2, _ := openControl(t, sess, daemonHello(mid, []byte("path-set-second00"), false))
	if in2.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("reconnect got no Welcome")
	}
	if in2.wait(5*time.Second, settings(false)) == nil {
		t.Fatal("stored setting was not sent on Welcome")
	}
}

// TestAccountRemovalForwardedUnchanged checks that a valid envelope reaches the online machine with
// its bytes unchanged, and that items without an envelope object are dropped.
func TestAccountRemovalForwardedUnchanged(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x75, r.pki.roots)
	mid := uuidOf(43)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-rm-0000000000"))

	env := json.RawMessage(`{"type":"hsulab.account-removal/1","payload":"cGF5bG9hZA","signatures":[]}`)
	r.feed.add("account_removal", mid, map[string]any{})
	r.feed.add("account_removal", mid, map[string]any{"envelope": "not-an-object"})
	r.feed.add("account_removal", mid, map[string]any{"envelope": json.RawMessage(`null`)})
	seq := r.feed.add("account_removal", mid, map[string]any{
		"removalId": "6e0b9d2a-4c1f-4e8b-9a7d-3f5c2b1e0d99", "envelope": env,
		"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	waitFor(t, 3*time.Second, "removal items applied", func() bool { return r.dir.lastFeedSeq() >= seq })

	// The rejected items come first in the feed, so the first removal the machine gets must be the valid one.
	rm := dm.in.wait(3*time.Second, func(e *controlv1.Envelope) bool { return e.GetAccountRemoval() != nil })
	if rm == nil {
		t.Fatal("online machine got no account removal")
	}
	if !bytes.Equal(rm.GetAccountRemoval().GetDocument(), env) {
		t.Fatalf("envelope changed: %s", rm.GetAccountRemoval().GetDocument())
	}
}

// TestCanceledCommandLeavesPendingAndIsNotSent checks that a canceled command item removes the
// pending command and sends nothing, even though it carries a command kind.
func TestCanceledCommandLeavesPendingAndIsNotSent(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x76, r.pki.roots)
	mid := uuidOf(44)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-cancel-00000"))
	isCmd := func(id string) func(*controlv1.Envelope) bool {
		return func(e *controlv1.Envelope) bool {
			return e.GetCommand() != nil && e.GetCommand().GetId() == id
		}
	}

	r.feed.add("command", mid, map[string]any{"commandId": "cmd-c1", "commandKind": "UPDATE"})
	if dm.in.wait(3*time.Second, isCmd("cmd-c1")) == nil {
		t.Fatal("command not delivered")
	}
	waitFor(t, 3*time.Second, "command pending", func() bool { return len(r.hub.pendingCommands(mid)) == 1 })

	r.feed.add("command", mid, map[string]any{"commandId": "cmd-c1", "commandKind": "UPDATE", "canceled": true})
	waitFor(t, 3*time.Second, "command canceled", func() bool { return len(r.hub.pendingCommands(mid)) == 0 })
	// The feed is applied in order and the control stream keeps that order, so a settings change after
	// the cancel is the signal that nothing about cmd-c1 is still on its way.
	r.feed.add("machine_settings", mid, map[string]any{"autoUpdate": false})
	barrier := dm.in.wait(3*time.Second, func(e *controlv1.Envelope) bool {
		if isCmd("cmd-c1")(e) {
			t.Error("canceled command was sent to the machine")
		}
		return e.GetMachineSettings() != nil && !e.GetMachineSettings().GetAutoUpdate()
	})
	if barrier == nil {
		t.Fatal("settings change after the cancel did not arrive")
	}
}

// TestCommandSentOncePerCarrier checks that a command the feed sends while the catch-up after Welcome
// runs goes out once on that carrier, and again on a new carrier.
func TestCommandSentOncePerCarrier(t *testing.T) {
	h := newHub(nil)
	first, second := &carrier{}, &carrier{}
	h.mu.Lock()
	h.machineLocked("m").active = first
	h.mu.Unlock()

	h.enqueueCommand("m", pendingCommand{id: "c1"})
	if c, cmds := h.commandsToSend("m", nil, "c1"); c != first || len(cmds) != 1 {
		t.Fatalf("feed send = %p %v, want the command on the active carrier", c, cmds)
	}
	if _, cmds := h.commandsToSend("m", first, ""); len(cmds) != 0 {
		t.Fatalf("catch-up resent %v on the same carrier", cmds)
	}
	if _, cmds := h.commandsToSend("m", second, ""); len(cmds) != 0 {
		t.Fatalf("catch-up of a carrier that is not active sent %v", cmds)
	}
	h.mu.Lock()
	h.machines["m"].active = second
	h.mu.Unlock()
	if _, cmds := h.commandsToSend("m", second, ""); len(cmds) != 1 {
		t.Fatalf("new carrier got %v, want the pending command again", cmds)
	}
}

// TestSampleCarriesNetworkRatesInJSON checks the network rates from the metrics message to the
// JSON payload of the metrics endpoint.
func TestSampleCarriesNetworkRatesInJSON(t *testing.T) {
	s := sampleFromProto(&controlv1.Metrics{CpuPercent: 1, NetworkRxBytesPerSec: 1500.5, NetworkTxBytesPerSec: 20})
	if s.NetworkRxBytesPerSec != 1500.5 || s.NetworkTxBytesPerSec != 20 {
		t.Fatalf("sample rates = %v, %v", s.NetworkRxBytesPerSec, s.NetworkTxBytesPerSec)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["networkRxBytesPerSec"] != 1500.5 || got["networkTxBytesPerSec"] != float64(20) {
		t.Fatalf("sample JSON = %s", raw)
	}
}

// TestAccessServiceEnabledReachesProto checks that a service with enabled false arrives disabled, and
// that a service without the key is enabled.
func TestAccessServiceEnabledReachesProto(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x77, r.pki.roots)
	dm := setupMachine(t, r, mach, uuidOf(45), ownerA, []byte("path-enab-0000000"))

	item := accessViewItemFor(ownerA, 1, "lab-enabled")
	entry := item["entries"].([]any)[0].(map[string]any)
	entry["services"] = []any{
		map[string]any{"name": "ssh", "protocol": "TCP", "port": 22, "enabled": false},
		map[string]any{"name": "web", "protocol": "TCP", "port": 80},
	}
	r.feed.setView(item)
	env := dm.in.wait(3*time.Second, isAccessView(1))
	if env == nil {
		t.Fatal("owned machine got no access view")
	}
	svcs := env.GetAccessView().GetEntries()[0].GetServices()
	if len(svcs) != 2 || svcs[0].GetEnabled() || !svcs[1].GetEnabled() {
		t.Fatalf("services enabled flags wrong: %v", svcs)
	}
}

// TestSampleLeavesUnknownGPUUtilizationOut checks that a GPU without a utilization reading (a vGPU
// answering "[N/A]") keeps its memory used and has no utilizationPercent in the JSON payload.
func TestSampleLeavesUnknownGPUUtilizationOut(t *testing.T) {
	busy := 37.0
	s := sampleFromProto(&controlv1.Metrics{Gpus: []*controlv1.GpuUsage{
		{UtilizationPercent: &busy, MemoryUsedBytes: 1 << 30},
		{MemoryUsedBytes: 2 << 30},
	}})
	raw, err := json.Marshal(s.GPUs)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"utilizationPercent":37,"memoryUsedBytes":1073741824},{"memoryUsedBytes":2147483648}]`
	if string(raw) != want {
		t.Fatalf("gpus JSON = %s, want %s", raw, want)
	}
}

// TestSampleCarriesV041Extras checks load, swap, cache, per-interface rates and GPU temperature,
// power and clock from the metrics message to the JSON payload (protocol v0.4.1); a value the
// daemon left unset (a vGPU's "[N/A]", an older daemon) is absent, never 0; a non-finite or
// negative reading, an unnamed interface and interfaces past the limit are dropped.
func TestSampleCarriesV041Extras(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	u := func(v uint64) *uint64 { return &v }
	clock := uint32(1785)
	ifaces := []*controlv1.InterfaceUsage{
		{Name: "eth0", RxBytesPerSec: 1000, TxBytesPerSec: 20},
		{Name: "", RxBytesPerSec: 1},
		{Name: "bad0", RxBytesPerSec: math.NaN()},
	}
	for i := range 10 {
		ifaces = append(ifaces, &controlv1.InterfaceUsage{Name: fmt.Sprintf("tun%d", i), RxBytesPerSec: 1})
	}
	s := sampleFromProto(&controlv1.Metrics{
		Load1: f(1.5), Load5: f(0), Load15: f(math.Inf(1)),
		SwapUsedBytes: u(0), SwapTotalBytes: u(0), MemoryCacheBytes: u(3 << 30),
		Interfaces: ifaces,
		Gpus: []*controlv1.GpuUsage{
			{MemoryUsedBytes: 1, TemperatureCelsius: f(61), PowerWatts: f(250.5), PowerLimitWatts: f(450), SmClockMhz: &clock},
			{MemoryUsedBytes: 2, SmClockMhz: &clock, PowerWatts: f(-1)},
		},
	})
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["load1"] != 1.5 || got["load5"] != float64(0) || got["load15"] != nil {
		t.Fatalf("load: %s", raw)
	}
	if got["swapTotalBytes"] != float64(0) || got["memoryCacheBytes"] != float64(3<<30) {
		t.Fatalf("no swap is a known 0, cache kept: %s", raw)
	}
	list := got["interfaces"].([]any)
	if len(list) != maxSampleInterfaces || list[0].(map[string]any)["name"] != "eth0" {
		t.Fatalf("interfaces: %v", list)
	}
	gpus, _ := json.Marshal(s.GPUs)
	want := `[{"memoryUsedBytes":1,"temperatureCelsius":61,"powerWatts":250.5,"powerLimitWatts":450,"smClockMhz":1785},` +
		`{"memoryUsedBytes":2,"smClockMhz":1785}]`
	if string(gpus) != want {
		t.Fatalf("gpus JSON = %s, want %s", gpus, want)
	}

	// An older daemon: none of the new keys.
	raw, _ = json.Marshal(sampleFromProto(&controlv1.Metrics{CpuPercent: 1}))
	for _, key := range []string{"load1", "swapUsedBytes", "memoryCacheBytes", "interfaces"} {
		if strings.Contains(string(raw), `"`+key+`"`) {
			t.Fatalf("%s present for an older daemon: %s", key, raw)
		}
	}
}
