package relay

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func edgeRoute(done <-chan struct{}) GatewayRoute {
	return GatewayRoute{MachineID: uuid.NewString(), Service: policy.Service{Name: "app", Protocol: "HTTP", Port: 8080, PublicRoute: true}, Port: 8080, Done: done}
}

func edgeRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://app.example:9999/path?q=1", nil)
	req.Header.Set(routeHeader, "app-route")
	return req
}

func TestGatewayEdgeAdmission(t *testing.T) {
	done := make(chan struct{})
	good := edgeRoute(done)
	rt := good
	calls := 0
	handler := NewGatewayEdge(func(_ context.Context, id string) (GatewayRoute, bool) { return rt, id == "app-route" }, func(_ context.Context, route, m, service string, p uint16) (net.Conn, error) {
		calls++
		if route != "app-route" || m != good.MachineID || service != good.Service.Name || p != 8080 {
			t.Fatal("dial did not match the approved route, machine, service and port")
		}
		return nil, net.ErrClosed
	})
	check := func(req *http.Request, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("status %d, want %d", w.Code, status)
		}
	}
	req := edgeRequest(t)
	req.Header.Add(routeHeader, "second")
	check(req, http.StatusBadRequest)
	req = edgeRequest(t)
	req.Header.Set(routeHeader, "missing")
	check(req, http.StatusNotFound)
	req = edgeRequest(t)
	req.Trailer = http.Header{}
	req.Trailer.Set(routeHeader, "second")
	check(req, http.StatusBadRequest)
	for _, change := range []func(*GatewayRoute){
		func(r *GatewayRoute) { r.MachineID = "localhost" },
		func(r *GatewayRoute) { r.Service.Name = "" },
		func(r *GatewayRoute) { r.Service.PublicRoute = false },
		func(r *GatewayRoute) { r.Service.Protocol = "TCP" },
		func(r *GatewayRoute) { r.Port = 8081 },
		func(r *GatewayRoute) { r.Port, r.Service.Port = 22, 22 },
		func(r *GatewayRoute) { r.Port, r.Service.Port = 65536, 65536 },
		func(r *GatewayRoute) { r.Done = nil },
	} {
		rt = good
		change(&rt)
		check(edgeRequest(t), http.StatusForbidden)
	}
	rt = good
	check(edgeRequest(t), http.StatusServiceUnavailable)
	close(done)
	check(edgeRequest(t), http.StatusForbidden)
	if calls != 1 {
		t.Fatalf("expected exactly one overlay dial, got %d", calls)
	}
}

type edgeHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (h *edgeHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func TestGatewayEdgeForward(t *testing.T) {
	for _, mode := range []string{"plain", "pending", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			revoked := make(chan struct{})
			rt := edgeRoute(revoked)
			a, b := net.Pipe()
			defer b.Close()
			front, visitor := net.Pipe()
			defer front.Close()
			defer visitor.Close()
			deadline := time.Now().Add(2 * time.Second)
			_ = b.SetDeadline(deadline)
			_ = visitor.SetDeadline(deadline)
			h := NewGatewayEdge(func(_ context.Context, id string) (GatewayRoute, bool) { return rt, id == "app-route" }, func(context.Context, string, string, string, uint16) (net.Conn, error) { return a, nil })
			req := edgeRequest(t)
			if mode == "websocket" {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}
			w := &edgeHijacker{httptest.NewRecorder(), front}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				h.ServeHTTP(w, req)
			}()
			target := bufio.NewReader(b)
			got, err := http.ReadRequest(target)
			if err != nil {
				t.Fatal(err)
			}
			_ = got.Body.Close()
			if len(got.Header.Values(routeHeader)) != 0 || got.RequestURI != "/path?q=1" || got.Host != "app.example:9999" {
				t.Fatal("bad routed request")
			}
			switch mode {
			case "plain":
				if !got.Close {
					t.Fatal("reusable request")
				}
				_, err = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: sid=x; Domain=.example; Secure\r\n\r\nok")
			case "websocket":
				_, err = io.WriteString(b, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSet-Cookie: sid=x; Domain=.example; Secure\r\n\r\nxyz")
				br := bufio.NewReader(visitor)
				res, e := http.ReadResponse(br, req)
				if e != nil {
					t.Fatal(e)
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Set-Cookie") != "sid=x; Secure" {
					t.Fatal("bad upgrade response")
				}
				var frame [3]byte
				if _, e = io.ReadFull(br, frame[:]); e != nil || string(frame[:]) != "xyz" {
					t.Fatalf("first frame lost: %v", e)
				}
				close(revoked)
			default:
				close(revoked)
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("handler did not stop")
			}
			if mode == "plain" && (w.Code != http.StatusOK || w.Body.String() != "ok" || w.Header().Get("Set-Cookie") != "sid=x; Secure") {
				t.Fatal("bad plain response")
			}
			if _, err := target.ReadByte(); err != io.EOF {
				t.Fatalf("target still open: %v", err)
			}
		})
	}
}

func TestGatewayEdgeRefusedUpgrade(t *testing.T) {
	for _, head := range []string{"HTTP/1.1 200 OK\r\n", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n"} {
		if err := copyRouteHeads(io.Discard, bufio.NewReader(strings.NewReader(head+"\r\n")), true); err == nil {
			t.Fatal("spliced without a WebSocket upgrade")
		}
	}
}

func TestGatewayEdgeDialWithdrawal(t *testing.T) {
	done := make(chan struct{})
	rt := edgeRoute(done)
	a, b := net.Pipe()
	defer b.Close()
	h := NewGatewayEdge(func(context.Context, string) (GatewayRoute, bool) { return rt, true },
		func(ctx context.Context, _, _, _ string, _ uint16) (net.Conn, error) {
			close(done)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("withdrawal left dial pending")
			}
			// Even a late success must be discarded without sending the request.
			return a, nil
		})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, edgeRequest(t))
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := bufio.NewReader(b).ReadByte(); err != io.EOF || w.Code != http.StatusServiceUnavailable {
		t.Fatal("late dial survived route replacement")
	}
}
