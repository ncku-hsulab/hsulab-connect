package internalfeed

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

type testTerminalWake struct {
	mu        sync.Mutex
	notices   chan struct{}
	local     chan struct{}
	listening bool
}

func (f *testTerminalWake) Wake(topic string) <-chan struct{} {
	if topic != store.TopicFeed {
		panic("unexpected topic")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notices
}
func (f *testTerminalWake) Listening() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.listening }
func (f *testTerminalWake) Changed() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.local
}

func (f *testTerminalWake) notify() {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(f.notices)
	f.notices = make(chan struct{})
}

// Publish flushed frames by value. Simulated time is not a memory barrier.
type terminalRecorder struct {
	*httptest.ResponseRecorder
	frames chan string
}

func (w *terminalRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.frames <- w.Body.String()
	w.Body.Reset()
}

func TestTerminalPush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &testTerminalWake{notices: make(chan struct{}), local: make(chan struct{}), listening: true}
		w := &terminalRecorder{httptest.NewRecorder(), make(chan string, 10)}
		var reads atomic.Int32
		var active atomic.Bool
		active.Store(true)
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			pushTerminal(t.Context(), w, f, active.Load, func() (EdgeState, error) {
				count := reads.Add(1)
				state := EdgeState{Machines: []EdgeMachine{}, Routes: []EdgeRoute{}, TerminalKeys: []json.RawMessage{}, Changes: []json.RawMessage{}}
				if count == 1 {
					f.notify()
				} // commit while reading first snapshot
				if count == 2 || count == 3 {
					state.TerminalKeys = []json.RawMessage{json.RawMessage(`{"kind":"terminal_key"}`)}
				}
				return state, nil
			})
		}()
		synctest.Wait()
		if len(w.frames) != 1 || <-w.frames == "" || reads.Load() != 1 {
			t.Fatal("no initial snapshot")
		}
		for range 100 {
			f.notify()
		}
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads.Load() != 2 || len(w.frames) != 1 || !strings.Contains(<-w.frames, "terminal_key") {
			t.Fatal("missed commit or unbatched burst")
		}

		f.notify()
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads.Load() != 3 || len(w.frames) != 0 {
			t.Fatal("unrelated change crossed stream")
		}
		time.Sleep(EdgeHeartbeat)
		synctest.Wait()
		if reads.Load() != 3 || len(w.frames) != 1 || <-w.frames != "\n" {
			t.Fatal("idle heartbeat must not fetch state")
		}
		f.mu.Lock()
		f.listening = false
		f.mu.Unlock()
		f.notify()
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads.Load() != 4 || len(w.frames) != 1 || !strings.HasSuffix(<-w.frames, `"terminalKeys":[],"changes":[]}`+"\n") {
			t.Fatal("withdrawal not pushed")
		}
		f.mu.Lock()
		close(f.local)
		f.local = make(chan struct{})
		f.mu.Unlock()
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads.Load() != 5 {
			t.Fatal("local commit did not wake disconnected listener")
		}
		active.Store(false)
		time.Sleep(EdgeHeartbeat)
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("retired identity kept streaming")
		}
	})
}

func TestTerminalStreamResync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f := &testTerminalWake{notices: make(chan struct{}), listening: true}
		w := httptest.NewRecorder()
		reads := 0
		go pushTerminal(ctx, w, f, func() bool { return true }, func() (EdgeState, error) { reads++; return EdgeState{}, nil })
		synctest.Wait()
		time.Sleep(feedFallback)
		synctest.Wait()
		if reads != 2 {
			t.Fatalf("got %d reads, expected only initial state and reconciliation", reads)
		}
	})
}

func TestTerminalStreamGrantExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f := &testTerminalWake{notices: make(chan struct{}), listening: true}
		w := httptest.NewRecorder()
		reads := 0
		go pushTerminal(ctx, w, f, func() bool { return true }, func() (EdgeState, error) {
			reads++
			if reads == 1 {
				return EdgeState{nextExpiry: time.Now().Add(time.Second), Machines: []EdgeMachine{{ID: "temporary"}}}, nil
			}
			return EdgeState{Machines: []EdgeMachine{}}, nil
		})
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if reads != 2 || !strings.Contains(w.Body.String(), `"machines":[]`) {
			t.Fatal("missed expiry without notification")
		}
	})
}
