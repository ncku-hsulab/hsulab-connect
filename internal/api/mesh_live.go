package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// All members see the same ephemeral traffic graph. Share one upstream
// connection per API replica. A slow reader skips samples, never blocks peers.
type networkFanout struct {
	mu      sync.Mutex
	current *networkSubscription
}
type networkSubscription struct {
	cancel  context.CancelFunc
	readers map[chan []byte]struct{}
}

func (m *RelayMetrics) watchNetwork() (<-chan []byte, func()) {
	h := &m.network
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.current == nil {
		ctx, cancel := context.WithCancel(context.Background())
		h.current = &networkSubscription{cancel: cancel, readers: make(map[chan []byte]struct{})}
		go m.readNetwork(ctx, h.current)
	}
	sub := h.current
	ch := make(chan []byte, 1)
	sub.readers[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(sub.readers, ch)
		if len(sub.readers) == 0 && h.current == sub {
			h.current = nil
			sub.cancel()
		}
	}
}

func (m *RelayMetrics) readNetwork(ctx context.Context, sub *networkSubscription) {
	h := &m.network
	defer func() {
		sub.cancel()
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.current == sub {
			h.current = nil
		}
		for ch := range sub.readers {
			close(ch)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.base+"/internal/mesh-network/live", nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	stream := *m.client
	stream.Timeout = 0
	deadline := time.AfterFunc(12*time.Second, sub.cancel)
	defer deadline.Stop()
	resp, err := stream.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(nil, (16<<20)+32)
	for scanner.Scan() {
		data, ok := bytes.CutPrefix(scanner.Bytes(), []byte("data:"))
		if !ok {
			continue
		}
		data = bytes.TrimSpace(data)
		if !json.Valid(data) || len(data) > 16<<20 {
			return
		}
		deadline.Reset(12 * time.Second)
		frame := append([]byte("event: traffic\ndata: "), data...)
		frame = append(frame, '\n', '\n')
		h.mu.Lock()
		for ch := range sub.readers {
			select {
			case ch <- frame:
			default:
			}
		}
		h.mu.Unlock()
	}
}

func (s *Server) streamMeshNetwork(w http.ResponseWriter, r *http.Request, p principal) {
	m, ok := s.metrics.(*RelayMetrics)
	if !ok || m == nil {
		s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "metrics_unavailable", title: "Metrics unavailable"})
		return
	}
	if err := s.rateLimited("live:"+p.UserID.String(), 10, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/event-stream")
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil || rc.Flush() != nil {
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), p.TokenExpires)
	defer cancel()
	events, leave := m.watchNetwork()
	defer leave()
	check := time.NewTicker(time.Minute)
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			if _, err := s.authenticate(r.WithContext(ctx)); err != nil {
				return
			}
		case frame, ok := <-events:
			if !ok || ctx.Err() != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := w.Write(frame); err != nil || rc.Flush() != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Time{})
		}
	}
}
