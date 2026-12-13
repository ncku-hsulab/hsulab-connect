package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeshNetworkSharedWatch(t *testing.T) {
	var clients atomic.Int32
	send := make(chan struct{})
	closed := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/mesh-network/live" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream request")
		}
		clients.Add(1)
		defer func() { closed <- struct{}{} }()
		w.Header().Set("Content-Type", "text/event-stream")
		select {
		case <-r.Context().Done():
			return
		case <-send:
		}
		_, _ = fmt.Fprint(w, "event: traffic\ndata: {\"items\":[]}\n\n")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	m := NewRelayMetrics(server.URL, server.Client())
	a, leaveA := m.watchNetwork()
	defer leaveA()
	b, leaveB := m.watchNetwork()
	defer leaveB()
	close(send)
	for _, ch := range []<-chan []byte{a, b} {
		select {
		case raw := <-ch:
			if string(raw) != "event: traffic\ndata: {\"items\":[]}\n\n" {
				t.Fatal("invalid frame")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no sample")
		}
	}
	leaveA()
	if clients.Load() != 1 {
		t.Fatal("unshared upstream")
	}
	select {
	case <-closed:
		t.Fatal("premature shutdown")
	default:
	}
	leaveB()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream still active")
	}
}
