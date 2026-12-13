package internalfeed

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

type testTerminalWake struct {
	notices   chan struct{}
	local     chan struct{}
	listening bool
}

func (f *testTerminalWake) Wake(topic string) <-chan struct{} {
	if topic != store.TopicFeed {
		panic("unexpected topic")
	}
	return f.notices
}
func (f *testTerminalWake) Listening() bool          { return f.listening }
func (f *testTerminalWake) Changed() <-chan struct{} { return f.local }
func (f *testTerminalWake) notify()                  { close(f.notices); f.notices = make(chan struct{}) }

func TestTerminalPush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &testTerminalWake{notices: make(chan struct{}), local: make(chan struct{}), listening: true}
		w := httptest.NewRecorder()
		var reads int
		active := true
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			pushTerminal(t.Context(), w, f, func() bool { return active }, func() (EdgeState, error) {
				reads++
				state := EdgeState{Machines: []EdgeMachine{}, Routes: []EdgeRoute{}, TerminalKeys: []json.RawMessage{}, Changes: []json.RawMessage{}}
				if reads == 1 {
					f.notify()
				} // commit while reading first snapshot
				if reads == 2 || reads == 3 {
					state.TerminalKeys = []json.RawMessage{json.RawMessage(`{"kind":"terminal_key"}`)}
				}
				return state, nil
			})
		}()
		synctest.Wait()
		if !w.Flushed || reads != 1 {
			t.Fatal("no initial snapshot")
		}
		for range 100 {
			f.notify()
		}
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads != 2 || !strings.Contains(w.Body.String(), "terminal_key") {
			t.Fatal("missed commit or unbatched burst")
		}
		before := w.Body.Len()
		f.notify()
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads != 3 || w.Body.Len() != before {
			t.Fatal("unrelated change crossed stream")
		}
		time.Sleep(EdgeHeartbeat)
		synctest.Wait()
		if reads != 3 || w.Body.Len() != before+1 {
			t.Fatal("idle heartbeat must not fetch state")
		}
		f.listening = false
		f.notify()
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads != 4 || !strings.HasSuffix(w.Body.String(), `"terminalKeys":[],"changes":[]}`+"\n") {
			t.Fatal("withdrawal not pushed")
		}
		close(f.local)
		f.local = make(chan struct{})
		time.Sleep(edgeBatchDelay)
		synctest.Wait()
		if reads != 5 {
			t.Fatal("local commit did not wake disconnected listener")
		}
		active = false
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
