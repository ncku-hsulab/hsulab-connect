package directory

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// lockedBuffer collects log lines from the leader goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) count(sub string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.buf.String(), sub)
}

// TestLeaderDoesNotSpin: while Portal answers 409 (another poll holds the credential), the leader keeps its lock
// and waits with jitter between polls. It must not release and re-acquire in a loop, and "acquired" is logged once.
func TestLeaderDoesNotSpin(t *testing.T) {
	st := storetest.Open(t)
	var polls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/connect-bridge/stream" {
			polls.Add(1)
			http.Error(w, "poll_in_progress", http.StatusConflict)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var logs lockedBuffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := NewClient(st, srv.URL, "token", log, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	<-done

	// The first poll is immediate; the next waits conflictBackoff (3 s plus jitter), so in two seconds there is one.
	if n := polls.Load(); n > 2 {
		t.Fatalf("leader polled %d times in 2 s while Portal said 409: it spins", n)
	}
	if n := logs.count("directory leader acquired"); n != 1 {
		t.Fatalf("\"directory leader acquired\" logged %d times, want 1", n)
	}
	if n := logs.count("level=WARN"); n > 0 {
		t.Fatalf("a 409 is not a warning: %d warn lines", n)
	}
}

// TestJitteredStaysInRange: jitter adds at most half the base, so retries of several replicas spread out.
func TestJitteredStaysInRange(t *testing.T) {
	base := 4 * time.Second
	for i := 0; i < 200; i++ {
		got := jittered(base)
		if got < base || got > base+base/2+time.Duration(1) {
			t.Fatalf("jittered(%s) = %s", base, got)
		}
	}
	if jittered(0) != 0 {
		t.Fatal("zero stays zero")
	}
}
