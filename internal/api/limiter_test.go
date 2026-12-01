package api

import (
	"fmt"
	"testing"
	"time"
)

// TestLimiterEvictsIdleKeys: keys whose window has passed are removed, so the map does not grow with the number of
// callers (H, rate limiter TTL eviction).
func TestLimiterEvictsIdleKeys(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	l := newLimiter(func() time.Time { return clock })
	for i := 0; i < 500; i++ {
		if ok, _ := l.allow(fmt.Sprintf("source-%d", i), 5, time.Minute); !ok {
			t.Fatalf("first request of key %d refused", i)
		}
	}
	if n := len(l.seen); n != 500 {
		t.Fatalf("keys after the burst: %d, want 500", n)
	}
	clock = clock.Add(2 * time.Minute)
	// The next call runs the sweep, which removes every key whose window passed.
	if ok, _ := l.allow("fresh", 5, time.Minute); !ok {
		t.Fatal("fresh key refused")
	}
	if n := len(l.seen); n != 1 {
		t.Fatalf("keys after the window: %d, want 1 (only the fresh key)", n)
	}
}

// TestLimiterStillLimits: the window still applies to a key within its window.
func TestLimiterStillLimits(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	l := newLimiter(func() time.Time { return clock })
	for i := 0; i < 2; i++ {
		if ok, _ := l.allow("k", 2, time.Minute); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	if ok, retry := l.allow("k", 2, time.Minute); ok || retry < 1 {
		t.Fatalf("third request allowed (ok=%v retry=%d)", ok, retry)
	}
}
