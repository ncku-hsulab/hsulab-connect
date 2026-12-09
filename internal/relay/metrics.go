package relay

import (
	"sync"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Metrics retention and sampling (design section 1, telemetry): one sample per machine every 60 s,
// kept for 24 h in relay memory. While someone watches a machine, the daemon sends every 2 s; those
// live samples are fanned out to watchers and are not stored, so the ring keeps its 60 s spacing.
const (
	metricsRetention = 24 * time.Hour
	metricsInterval  = 60 * time.Second
	metricsRingSize  = int(metricsRetention / metricsInterval)
	watcherBuffer    = 16
)

// sample is one usage measurement. Its JSON form is the internal metrics API payload.
type sample struct {
	At              time.Time   `json:"at"`
	CPUPercent      float64     `json:"cpuPercent"`
	MemoryUsedBytes uint64      `json:"memoryUsedBytes"`
	GPUs            []gpuUsage  `json:"gpus"`
	Disks           []diskUsage `json:"disks"`
	// Network throughput of the machine, bytes per second, as the daemon measured it.
	NetworkRxBytesPerSec float64 `json:"networkRxBytesPerSec"`
	NetworkTxBytesPerSec float64 `json:"networkTxBytesPerSec"`
	// Protocol v0.4.1 (2026-12-06). Each is left out when the daemon did not send it: an older
	// daemon, or a value the machine cannot read. Never 0 for unknown.
	Load1            *float64         `json:"load1,omitempty"`
	Load5            *float64         `json:"load5,omitempty"`
	Load15           *float64         `json:"load15,omitempty"`
	SwapUsedBytes    *uint64          `json:"swapUsedBytes,omitempty"`
	SwapTotalBytes   *uint64          `json:"swapTotalBytes,omitempty"`
	MemoryCacheBytes *uint64          `json:"memoryCacheBytes,omitempty"`
	Interfaces       []interfaceUsage `json:"interfaces,omitempty"`
}

type gpuUsage struct {
	// UtilizationPercent is nil when the GPU does not report it (a vGPU answers "[N/A]").
	UtilizationPercent *float64 `json:"utilizationPercent,omitempty"`
	MemoryUsedBytes    uint64   `json:"memoryUsedBytes"`
	// Nil when the GPU does not report them (a vGPU answers "[N/A]" for temperature and power).
	TemperatureCelsius *float64 `json:"temperatureCelsius,omitempty"`
	PowerWatts         *float64 `json:"powerWatts,omitempty"`
	PowerLimitWatts    *float64 `json:"powerLimitWatts,omitempty"`
	SMClockMHz         *uint32  `json:"smClockMhz,omitempty"`
}

// interfaceUsage is one named interface's throughput, bytes per second.
type interfaceUsage struct {
	Name          string  `json:"name"`
	RxBytesPerSec float64 `json:"rxBytesPerSec"`
	TxBytesPerSec float64 `json:"txBytesPerSec"`
}

// Limits on what a daemon may put in one sample's interface list (the daemon sends at most 8,
// named as the OS names them; Linux and macOS names are at most 15 bytes).
const (
	maxSampleInterfaces = 8
	maxInterfaceName    = 64
	// GPUs, disks and mount paths are bounded the same way, so one stored sample stays a few KiB and a machine's
	// 24 h ring a few MiB, whatever a daemon sends (audit F3).
	maxSampleGPUs  = 16
	maxSampleDisks = 64
	maxDiskMount   = 256
)

type diskUsage struct {
	Mount     string `json:"mount"`
	UsedBytes uint64 `json:"usedBytes"`
}

// ring holds at most metricsRingSize samples, oldest first on read. It grows with the samples
// that arrive, so an idle machine costs nothing; once full, the oldest sample is overwritten.
type ring struct {
	buf        []sample
	start      int
	lastStored time.Time
}

func newRing() *ring { return &ring{} }

func (r *ring) push(s sample) {
	if len(r.buf) < metricsRingSize {
		// Still growing: start is always 0 until the ring is full.
		r.buf = append(r.buf, s)
		return
	}
	r.buf[r.start] = s
	r.start = (r.start + 1) % len(r.buf)
}

// since returns the samples at or after t, oldest first.
func (r *ring) since(t time.Time) []sample {
	var out []sample
	for i := range r.buf {
		s := r.buf[(r.start+i)%len(r.buf)]
		if !s.At.Before(t) {
			out = append(out, s)
		}
	}
	return out
}

// metricsStore keeps the rings and the live watchers of every machine.
type metricsStore struct {
	mu       sync.Mutex
	rings    map[string]*ring
	watchers map[string]map[chan sample]struct{}
	// onWatch is called outside mu when a machine gains its first watcher or loses its last one.
	onWatch func(machineID string, watching bool)
}

func newMetricsStore(onWatch func(string, bool)) *metricsStore {
	return &metricsStore{
		rings:    make(map[string]*ring),
		watchers: make(map[string]map[chan sample]struct{}),
		onWatch:  onWatch,
	}
}

// ingest stores a sample when the 60 s spacing allows it, and fans it out to live watchers.
func (m *metricsStore) ingest(machineID string, s sample, now time.Time) {
	s.At = now
	m.mu.Lock()
	rg, ok := m.rings[machineID]
	if !ok {
		rg = newRing()
		m.rings[machineID] = rg
	}
	if rg.lastStored.IsZero() || now.Sub(rg.lastStored) >= metricsInterval {
		rg.push(s)
		rg.lastStored = now
	}
	chans := make([]chan sample, 0, len(m.watchers[machineID]))
	for ch := range m.watchers[machineID] {
		chans = append(chans, ch)
	}
	m.mu.Unlock()
	for _, ch := range chans {
		select {
		case ch <- s:
		default:
			// A slow watcher misses samples rather than slowing the control stream.
		}
	}
}

// rangeSamples returns the stored samples of the last d.
func (m *metricsStore) rangeSamples(machineID string, d time.Duration) []sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	rg, ok := m.rings[machineID]
	if !ok {
		return nil
	}
	return rg.since(time.Now().Add(-d))
}

// watch registers a live watcher. The returned cancel removes it and must be called.
func (m *metricsStore) watch(machineID string) (<-chan sample, func()) {
	ch := make(chan sample, watcherBuffer)
	m.mu.Lock()
	set, ok := m.watchers[machineID]
	if !ok {
		set = make(map[chan sample]struct{})
		m.watchers[machineID] = set
	}
	set[ch] = struct{}{}
	first := len(set) == 1
	m.mu.Unlock()
	if first && m.onWatch != nil {
		m.onWatch(machineID, true)
	}
	cancel := func() {
		m.mu.Lock()
		set := m.watchers[machineID]
		delete(set, ch)
		last := len(set) == 0
		if last {
			delete(m.watchers, machineID)
		}
		m.mu.Unlock()
		if last && m.onWatch != nil {
			m.onWatch(machineID, false)
		}
	}
	return ch, cancel
}

// watching reports whether a machine has live watchers.
func (m *metricsStore) watching(machineID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.watchers[machineID]) > 0
}

// metricsModeInterval returns the sampling interval the daemon should use.
func metricsModeInterval(watching bool) uint32 {
	if watching {
		return metricsLiveMS
	}
	return metricsIdleMS
}

// metricsModeEnvelopeFor builds the MetricsMode message for a machine's watcher state.
func metricsModeEnvelopeFor(watching bool) *controlv1.Envelope {
	return metricsModeEnvelope(metricsModeInterval(watching))
}
