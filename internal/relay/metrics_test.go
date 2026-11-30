package relay

import (
	"testing"
	"time"
)

// TestRingKeeps24hAt60s checks the retention rule: one stored sample per 60 s, at most 24 h of them,
// returned oldest first.
func TestRingKeeps24hAt60s(t *testing.T) {
	if metricsRingSize != 1440 {
		t.Fatalf("ring size = %d, want 1440 (24 h at 60 s)", metricsRingSize)
	}
	store := newMetricsStore(nil)
	base := time.Now().Add(-48 * time.Hour)
	for i := range 2000 {
		store.ingest("m", sample{CPUPercent: float64(i)}, base.Add(time.Duration(i)*metricsInterval))
	}
	got := store.rangeSamples("m", 24*time.Hour)
	if len(got) == 0 || len(got) > metricsRingSize {
		t.Fatalf("samples in range = %d", len(got))
	}
	for i := 1; i < len(got); i++ {
		if !got[i].At.After(got[i-1].At) {
			t.Fatal("samples are not oldest first")
		}
	}
}

// TestIngestSpacingAndWatchers checks that unstored live samples still reach watchers, that the
// first watcher and the last one trigger the mode callback, and that a slow watcher never blocks
// ingest.
func TestIngestSpacingAndWatchers(t *testing.T) {
	var modes []bool
	store := newMetricsStore(func(_ string, watching bool) { modes = append(modes, watching) })
	now := time.Now()
	ch, cancel := store.watch("m")
	for i := range 3 {
		store.ingest("m", sample{CPUPercent: float64(i)}, now.Add(time.Duration(i)*time.Second))
	}
	if len(store.rangeSamples("m", time.Hour)) != 1 {
		t.Fatal("samples 1 s apart must store only the first")
	}
	if got := len(ch); got != 3 {
		t.Fatalf("watcher buffered %d samples, want 3", got)
	}
	for i := range 100 {
		store.ingest("m", sample{}, now.Add(time.Duration(i)*time.Millisecond))
	}
	cancel()
	if len(modes) != 2 || !modes[0] || modes[1] {
		t.Fatalf("mode transitions = %v, want [true false]", modes)
	}
	if store.watching("m") {
		t.Fatal("watcher still registered after cancel")
	}
}

// TestRingGrowsWithSamples checks that an idle or lightly used machine does not allocate the full
// retention window up front.
func TestRingGrowsWithSamples(t *testing.T) {
	rg := newRing()
	if len(rg.buf) != 0 {
		t.Fatalf("new ring holds %d slots, want 0", len(rg.buf))
	}
	base := time.Now()
	for i := range 3 {
		rg.push(sample{At: base.Add(time.Duration(i) * time.Minute)})
	}
	if len(rg.buf) != 3 {
		t.Fatalf("ring after 3 samples holds %d slots, want 3", len(rg.buf))
	}
	if got := rg.since(base); len(got) != 3 {
		t.Fatalf("since returned %d samples, want 3", len(got))
	}
}
