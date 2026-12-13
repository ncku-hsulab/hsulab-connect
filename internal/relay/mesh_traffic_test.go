package relay

import (
	"bufio"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestMeshTrafficStream(t *testing.T) {
	r := startRelay(t, nil)
	source, target := uuidOf(401), uuidOf(402)
	one := setupMachine(t, r, newClientIdentity(t, 0x44, r.pki.roots), source, ownerA, []byte("path-map-0000001"))
	// Watching one host and watching the map must not cancel one another.
	_, stopHost := r.meta.watch(source)
	defer stopHost()
	expectMode := func(d *daemon, live, mesh bool) {
		t.Helper()
		got := d.in.wait(4*time.Second, func(msg *controlv1.Envelope) bool {
			mode := msg.GetMetricsMode()
			return mode != nil && mode.IntervalMs == metricsModeInterval(live) && mode.MeshWatch == mesh
		})
		if got == nil {
			t.Fatalf("missing mode: live=%v mesh=%v", live, mesh)
		}
	}
	expectMode(one, true, false)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.InternalAddr().String()+"/internal/mesh-network/live", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("stream did not start")
	}
	expectMode(one, true, true)
	// A machine arriving while the stream is open receives the current mode on admission.
	two := setupMachine(t, r, newClientIdentity(t, 0x45, r.pki.roots), target, ownerB, []byte("path-map-0000002"))
	expectMode(two, true, true)
	_, stopMap := r.hub.watchTraffic()
	defer stopMap()
	one.send(t, reportFrame(t, &controlv1.Metrics{MeshTraffic: []*controlv1.MeshTraffic{
		{PeerId: target, Path: "direct", TxBytes: 109, RxBytes: 89, TxBps: 54.5, RxBps: 44.5},
	}}))
	scanner := bufio.NewScanner(resp.Body)
	var data struct {
		Items []meshObservation `json:"items"`
	}
	for len(data.Items) == 0 && scanner.Scan() {
		if scanner.Text() != "event: traffic" || !scanner.Scan() {
			t.Fatal("bad event type")
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(scanner.Text(), "data: ")), &data); err != nil {
			t.Fatal(err)
		}
		if !scanner.Scan() || scanner.Text() != "" {
			t.Fatal("bad frame boundary")
		}
	}
	if len(data.Items) != 1 {
		t.Fatalf("observation missing: %v", scanner.Err())
	}
	got := data.Items[0]
	if got.From != source || got.To != target || got.At.IsZero() || got.Path != "direct" || got.TxBytes != 109 || got.RxBytes != 89 || got.TxBps != 54.5 || got.RxBps != 44.5 {
		t.Fatal("incorrect observation")
	}
	raw, err := json.Marshal(r.meta.rangeSamples(source, time.Hour))
	if err != nil || strings.Contains(string(raw), target) {
		t.Fatal("peer data in ordinary metrics")
	}
	cancel()
	waitFor(t, 3*time.Second, "remaining viewer", func() bool {
		r.hub.mu.Lock()
		defer r.hub.mu.Unlock()
		return r.hub.traffic != nil && len(r.hub.traffic.viewers) == 1
	})
	stopMap()
	expectMode(one, true, false)
	expectMode(two, false, false)
	r.hub.mu.Lock()
	retained := r.hub.traffic != nil
	r.hub.mu.Unlock()
	if retained {
		t.Fatal("last subscriber left without discarding map")
	}
	stopHost()
	expectMode(one, false, false)
}

func TestMeshTrafficExpiryAndValidation(t *testing.T) {
	r := &Relay{dir: newDirectory()}
	h := newHub(r)
	id, peer := uuidOf(811), uuidOf(812)
	source := &carrier{machineID: id, client: clientDaemon}
	target := &carrier{machineID: peer, client: clientDaemon}
	for _, c := range []*carrier{source, target} {
		h.machineLocked(c.machineID).active = c
		r.dir.setMachineKey(c.machineID, c.machineID, nil, ownerA)
		h.carriers[c] = struct{}{}
	}
	b := &meshBroadcast{latest: make(map[*carrier][]meshObservation)}
	h.traffic = b
	now := time.Now()
	rows := []*controlv1.MeshTraffic{
		nil,
		{PeerId: peer, Path: "lan", RxBps: math.NaN()},
		{PeerId: peer, Path: "lan", TxBps: math.Inf(1)},
		{PeerId: peer, Path: "lan", TxBps: -7},
		{PeerId: id, Path: "lan"},
		{PeerId: uuidOf(813), Path: "lan"},
		{PeerId: peer, Path: "192.0.2.1"},
		{PeerId: "localhost:22", Path: "lan"},
		{PeerId: peer, Path: "lan"},
		{PeerId: peer, Path: "relay"},
		{PeerId: "gateway", Path: "relay", TxBytes: 1},
	}
	h.ingestTraffic(source, rows, now)
	if got := b.latest[source]; len(got) != 2 || got[0].To != peer || got[0].Path != "lan" || got[1].To != "gateway" {
		t.Fatalf("invalid report %v", got)
	}
	const empty = "event: traffic\ndata: {\"items\":[]}\n\n"
	frame := string(meshFrame(h.trafficSnapshot(b, now)))
	if !strings.Contains(frame, peer) || strings.Contains(frame, "gateway") {
		t.Fatal("offline service leaked or peer dropped")
	}
	target.bye.Store(true)
	if string(meshFrame(h.trafficSnapshot(b, now))) != empty {
		t.Fatal("offline peer retained")
	}
	target.bye.Store(false)
	if string(meshFrame(h.trafficSnapshot(b, now.Add(4*meshSampleInterval)))) != empty {
		t.Fatal("stale sample retained")
	}
	h.ingestTraffic(source, rows, now)
	h.machineLocked(id).active = &carrier{machineID: id, client: clientDaemon}
	h.ingestTraffic(source, nil, now)
	if string(meshFrame(h.trafficSnapshot(b, now))) != empty {
		t.Fatal("replaced source still visible")
	}
}
