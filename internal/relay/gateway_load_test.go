package relay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

// Hold Over 2,048 authenticated requests to a single route open simultaneously.
// This checks the HTTP admission path and isolation, not physical link speed.
func TestGatewayConcurrentIdentities(t *testing.T) {
	const total = 2100
	var routes edgeRoutes
	if err := routes.replace([]internalfeed.EdgeRoute{{ID: "app-route", MachineID: uuid.NewString(), Service: "app", Port: 8080}}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = routes.replace(nil) }()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	arrived := make(chan struct{}, total)
	release := make(chan struct{})
	handler := NewGatewayEdge(routes.resolve, func(context.Context, string, string, string, uint16) (net.Conn, error) {
		client, target := net.Pipe()
		go func() {
			defer target.Close()
			req, err := http.ReadRequest(bufio.NewReader(target))
			if err != nil {
				return
			}
			_ = req.Body.Close()
			arrived <- struct{}{}
			select {
			case <-ctx.Done():
				return
			case <-release:
			}
			id := req.Header.Get("X-Auth-Request-User")
			if req.Header.Get(routeHeader) != "" || req.Header.Get("X-HsuLab-Identity") != "signed-"+id {
				id = "mismatch"
			}
			_, _ = fmt.Fprintf(target, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(id), id)
		}()
		return client, nil
	})
	results := make(chan error, total)
	for i := range total {
		go func() {
			id := strconv.Itoa(i)
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://app.example/", nil)
			req.Header.Set(routeHeader, "app-route")
			req.Header.Set("X-Auth-Request-User", id)
			req.Header.Set("X-HsuLab-Identity", "signed-"+id)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK || w.Body.String() != id {
				results <- fmt.Errorf("request %s status %d body %q", id, w.Code, w.Body.String())
				return
			}
			results <- nil
		}()
	}
	for i := range total {
		select {
		case <-arrived:
		case err := <-results:
			t.Fatalf("finished before release at %d: %v", i, err)
		case <-ctx.Done():
			t.Fatalf("only %d concurrent requests", i)
		}
	}
	close(release)
	for range total {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

// A thousand offline entries must not trigger any dials during directory refresh.
func TestGatewayOfflineDirectory(t *testing.T) {
	var routes edgeRoutes
	entries := make([]internalfeed.EdgeRoute, 1000)
	for i := range entries {
		entries[i] = internalfeed.EdgeRoute{ID: uuid.NewString(), MachineID: uuid.NewString(), Service: "app", Port: 8080}
	}
	if err := routes.replace(entries); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = routes.replace(nil) }()
	calls := 0
	handler := NewGatewayEdge(routes.resolve, func(context.Context, string, string, string, uint16) (net.Conn, error) { calls++; return nil, io.EOF })
	for _, i := range []int{0, 999} {
		req := edgeRequest(t)
		req.Header.Set(routeHeader, entries[i].ID)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("offline status %d", w.Code)
		}
	}
	if calls != 2 {
		t.Fatalf("expected only the requested dials, got %d", calls)
	}
}
