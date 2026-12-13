package relay

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

const meshSampleInterval = metricsLiveMS * time.Millisecond

// A map watch is separate from the per-machine historical metrics rings.
// The hub owns one broadcast across all viewers, discarded on last unsubscribe.
// hub.mu protects membership and latest. Published report slices are immutable.
type meshBroadcast struct {
	viewers map[chan []byte]struct{}
	latest  map[*carrier][]meshObservation
	done    chan struct{}
}

type meshObservation struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	Path    string    `json:"path"`
	TxBps   float64   `json:"txBps"`
	RxBps   float64   `json:"rxBps"`
	TxBytes uint64    `json:"txBytes"`
	RxBytes uint64    `json:"rxBytes"`
	At      time.Time `json:"at"`
}

func (h *hub) watchTraffic() (<-chan []byte, func()) {
	ch := make(chan []byte, 1)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.traffic == nil {
		h.traffic = &meshBroadcast{
			viewers: make(map[chan []byte]struct{}),
			latest:  make(map[*carrier][]meshObservation),
			done:    make(chan struct{}),
		}
		h.refreshModesLocked()
		go h.broadcastTraffic(h.traffic)
	}
	b := h.traffic
	b.viewers[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.traffic != b {
			return
		}
		delete(b.viewers, ch)
		if len(b.viewers) == 0 {
			h.traffic = nil
			close(b.done)
			h.refreshModesLocked()
		}
	}
}

func (h *hub) refreshModesLocked() {
	for _, ms := range h.machines {
		ms.active.wakeMetrics()
	}
}

func (h *hub) ingestTraffic(c *carrier, peers []*controlv1.MeshTraffic, now time.Time) {
	h.mu.Lock()
	b := h.traffic
	ms := h.machines[c.machineID]
	if b == nil || ms == nil || ms.active != c || c.client != clientDaemon || c.bye.Load() {
		h.mu.Unlock()
		return
	}
	if len(peers) == 0 {
		delete(b.latest, c)
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	// No numeric or string field from an endpoint may select the reporter,
	// create an unregistered machine, or inject a non-finite JSON number.
	seen := make(map[string]struct{})
	var rows []meshObservation
	for _, p := range peers {
		to := p.GetPeerId()
		if to == c.machineID || !validTrafficRate(p.GetTxBps()) || !validTrafficRate(p.GetRxBps()) {
			continue
		}
		if _, dup := seen[to]; dup {
			continue
		}
		switch p.GetPath() {
		case "unknown":
			if p.TxBytes == 0 && p.RxBytes == 0 && p.TxBps == 0 && p.RxBps == 0 {
				continue
			}
		case "lan", "direct", "relay":
		default:
			continue
		}
		if to != "gateway" && to != "web-terminal" {
			if len(to) != 36 || uuid.Validate(to) != nil || !h.r.dir.knownMachine(to) {
				continue
			}
		}
		seen[to] = struct{}{}
		rows = append(rows, meshObservation{
			From: c.machineID, To: to, Path: p.Path, At: now.UTC(),
			TxBps: p.TxBps, RxBps: p.RxBps, TxBytes: p.TxBytes, RxBytes: p.RxBytes,
		})
	}
	slices.SortFunc(rows, func(a, b meshObservation) int { return strings.Compare(a.To, b.To) })
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.traffic == b && ms.active == c {
		b.latest[c] = rows
	}
}

func validTrafficRate(rate float64) bool { return rate >= 0 && !math.IsInf(rate, 1) }

// Copy only references while holding the hub lock. Index by the active
// carrier itself: a previous login's counters cannot follow a replacement.
func (h *hub) trafficSnapshot(b *meshBroadcast, now time.Time) map[string][]meshObservation {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.traffic != b {
		return nil
	}
	online := make(map[string][]meshObservation)
	for c := range h.carriers {
		if c.bye.Load() {
			continue
		}
		if c.client == clientEdge && c.edgeScope.Load() != nil {
			online[c.edgeKind()] = nil
			continue
		}
		if ms := h.machines[c.machineID]; c.client != clientDaemon || ms == nil || ms.active != c {
			continue
		}
		rows := b.latest[c]
		if len(rows) > 0 && now.Sub(rows[0].At) > 3*meshSampleInterval {
			delete(b.latest, c)
			rows = nil
		}
		online[c.machineID] = rows
	}
	return online
}

// Encode once per tick regardless of watcher count. Bound the whole SSE frame,
// not peer count. A partial frame always says that it is incomplete.
func meshFrame(online map[string][]meshObservation) []byte {
	var buf bytes.Buffer
	buf.WriteString("event: traffic\ndata: {\"items\":[")
	const overflow = "],\"truncated\":true}\n\n"
	ids := make([]string, 0, len(online))
	for id, rows := range online {
		if len(rows) > 0 {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	enc := json.NewEncoder(&buf)
	first := true
	for _, id := range ids {
		for _, row := range online[id] {
			if _, ok := online[row.To]; !ok {
				continue
			}
			before := buf.Len()
			if !first {
				buf.WriteByte(',')
			}
			if err := enc.Encode(row); err != nil || buf.Len()+len(overflow) > maxFrameBytes {
				buf.Truncate(before)
				buf.WriteString(overflow)
				return buf.Bytes()
			}
			buf.Truncate(buf.Len() - 1) // JSON encoder's newline would terminate SSE data.
			first = false
		}
	}
	buf.WriteString("]}\n\n")
	return buf.Bytes()
}

func (h *hub) broadcastTraffic(b *meshBroadcast) {
	ticker := time.NewTicker(meshSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-h.r.closing:
			return
		case now := <-ticker.C:
			snap := h.trafficSnapshot(b, now)
			if snap == nil {
				return
			}
			frame := meshFrame(snap)
			h.mu.Lock()
			for ch := range b.viewers {
				// Keep only the newest complete frame for a slow consumer.
				select {
				case <-ch:
				default:
				}
				ch <- frame
			}
			h.mu.Unlock()
		}
	}
}

func (r *Relay) handleMeshLive(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	stream, cancel := r.hub.watchTraffic()
	defer cancel()
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if rc.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil || rc.Flush() != nil {
		return
	}
	for {
		select {
		case <-req.Context().Done():
			return
		case <-r.closing:
			return
		case frame := <-stream:
			if rc.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
				return
			}
			if _, err := w.Write(frame); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
