package relay

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// GatewayRoute is an approved attachment and its independently verified
// service. Port comes from the attachment, Service from the signed policy.
// The resolver must close Done on replacement, withdrawal or loss of trust.
type GatewayRoute struct {
	MachineID string
	Service   policy.Service
	Port      uint32
	Done      <-chan struct{}
}

// GatewayResolver looks up a current attachment by its trusted ingress ID.
// It must check gateway authorization, reductions and service name binding.
type GatewayResolver func(context.Context, string) (GatewayRoute, bool)

// GatewayDial checks the entire attachment against the current overlay view
// before opening TCP. Several routes can share a machine and port.
type GatewayDial func(ctx context.Context, route, machine, service string, port uint16) (net.Conn, error)

const (
	gatewayMachineLimit = 1024
	gatewayTotalLimit   = 2048
)

// Requests and sockets have separate limits. Idle sockets and detached
// Transport dials still consume capacity even after a request has returned.
type gatewayBudget struct {
	mu        sync.Mutex
	byMachine map[string]int
	total     int
}

func (b *gatewayBudget) acquire(machine string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= gatewayTotalLimit || b.byMachine[machine] >= gatewayMachineLimit {
		return false
	}
	if b.byMachine == nil {
		b.byMachine = make(map[string]int)
	}
	b.total++
	b.byMachine[machine]++
	return true
}

func (b *gatewayBudget) release(machine string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total--
	b.byMachine[machine]--
	if b.byMachine[machine] == 0 {
		delete(b.byMachine, machine)
	}
}

type gatewayConn struct {
	net.Conn
	release func()
}

func (c *gatewayConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

type gatewayVersion struct {
	id string
	GatewayRoute
}

type gatewayPool struct {
	ctx   context.Context
	proxy *httputil.ReverseProxy
}

// NewGatewayEdge serves trusted ingress requests after forwardAuth. The
// handler owns no carrier or network dialer. It cannot fall back to the
// relay's HTTP_ROUTE path. The caller supplies a private HTTP/1 listener.
func NewGatewayEdge(resolve GatewayResolver, dial GatewayDial) http.Handler {
	var requests, sockets gatewayBudget
	var pools sync.Map // gatewayVersion -> *gatewayPool
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		id, err := takeRouteHeader(req.Header)
		_, trailer := req.Trailer[http.CanonicalHeaderKey(routeHeader)]
		upgrade := isUpgrade(req)
		if err != nil || trailer || req.Method == http.MethodConnect || (upgrade && (req.Method != http.MethodGet || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket"))) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if resolve == nil || dial == nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		rt, ok := resolve(req.Context(), id)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		port := rt.approvedPort()
		if port == 0 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !requests.acquire(rt.MachineID) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		defer requests.release(rt.MachineID)
		v := gatewayVersion{id, rt}
		pool := v.pool(&pools, &sockets, resolve, dial)
		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()
		stop := context.AfterFunc(pool.ctx, cancel)
		defer stop()
		if ctx.Err() != nil || rt.approvedPort() != port {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if upgrade {
			conn, err := v.open(ctx, pool.ctx, &sockets, resolve, dial)
			if err != nil {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			defer conn.Close()
			stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopConn()
			gatewayUpgrade(ctx, w, req, conn)
			return
		}
		if req.Body != nil && req.Body != http.NoBody {
			stopBody := context.AfterFunc(ctx, func() { _ = req.Body.Close() })
			defer stopBody()
		}
		pool.proxy.ServeHTTP(w, req.WithContext(ctx))
	})
}

func (rt GatewayRoute) approvedPort() uint16 {
	id, err := uuid.Parse(rt.MachineID)
	if err != nil || id == uuid.Nil || id.String() != rt.MachineID || rt.Done == nil ||
		rt.Service.Name == "" || !rt.Service.PublicRoute || rt.Service.Protocol != "HTTP" ||
		rt.Port == 0 || rt.Port > 65535 || rt.Port == 22 || int(rt.Port) != rt.Service.Port {
		return 0
	}
	select {
	case <-rt.Done:
		return 0
	default:
		return uint16(rt.Port)
	}
}

// A transport may dial after the initiating request has gone away. Check
// both the attachment and its generation before and after the overlay dial.
func (v gatewayVersion) open(parent, lifetime context.Context, sockets *gatewayBudget, resolve GatewayResolver, dial GatewayDial) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, helloTimeout)
	defer cancel()
	stop := context.AfterFunc(lifetime, cancel)
	defer stop()
	valid := func() bool {
		rt, ok := resolve(ctx, v.id)
		return ok && rt == v.GatewayRoute && rt.approvedPort() != 0 && ctx.Err() == nil && lifetime.Err() == nil
	}
	port := v.approvedPort()
	if port == 0 || !valid() || !sockets.acquire(v.MachineID) {
		return nil, net.ErrClosed
	}
	conn, err := dial(ctx, v.id, v.MachineID, v.Service.Name, port)
	if err != nil || conn == nil || !valid() {
		if conn != nil {
			_ = conn.Close()
		}
		sockets.release(v.MachineID)
		return nil, net.ErrClosed
	}
	return &gatewayConn{Conn: conn, release: sync.OnceFunc(func() { sockets.release(v.MachineID) })}, nil
}

func (v gatewayVersion) pool(pools *sync.Map, sockets *gatewayBudget, resolve GatewayResolver, dial GatewayDial) *gatewayPool {
	if p, ok := pools.Load(v); ok {
		return p.(*gatewayPool)
	}
	ctx, cancel := context.WithCancel(context.Background())
	transport := &http.Transport{
		DialContext: func(parent context.Context, _, _ string) (net.Conn, error) {
			return v.open(parent, ctx, sockets, resolve, dial)
		},
		DisableCompression:     true,
		MaxIdleConns:           32,
		MaxIdleConnsPerHost:    32,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  targetHeadTimeout,
		MaxResponseHeaderBytes: routeHeadLimit,
	}
	pool := &gatewayPool{ctx: ctx, proxy: &httputil.ReverseProxy{
		Transport: transport,
		Rewrite:   rewriteGatewayRequest,
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return net.ErrClosed
			}
			cookies := resp.Header.Values("Set-Cookie")
			resp.Header.Del("Set-Cookie")
			for _, c := range cookies {
				resp.Header.Add("Set-Cookie", hostOnlyCookie(c))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		},
	}}
	if p, loaded := pools.LoadOrStore(v, pool); loaded {
		cancel()
		return p.(*gatewayPool)
	}
	go func() {
		<-v.Done
		cancel()
		transport.CloseIdleConnections()
		pools.Delete(v)
	}()
	return pool
}

// The transport never resolves this placeholder. Each route version owns a
// private pool, while the visitor's Host and authentication stay per request.
func rewriteGatewayRequest(r *httputil.ProxyRequest) {
	r.Out.URL.Scheme, r.Out.URL.Host = "http", "gateway.invalid"
	r.Out.URL.User = nil
	r.Out.URL.RawQuery = r.In.URL.RawQuery
	r.Out.Host = r.In.Host
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if values := r.In.Header.Values(key); len(values) > 0 && !containsToken(r.In.Header.Get("Connection"), key) {
			r.Out.Header[key] = values
		}
	}
}

// Hijacked connections outlive net/http's request handling and must be
// closed explicitly on revocation. Preserve already-buffered frames at both ends.
func gatewayUpgrade(ctx context.Context, w http.ResponseWriter, req *http.Request, target net.Conn) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	_ = target.SetDeadline(time.Now().Add(targetHeadTimeout))
	if req.Write(target) != nil {
		return
	}
	br := bufio.NewReaderSize(target, routeHeadLimit)
	if copyRouteHeads(client, br, true) != nil {
		return
	}
	_ = target.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(target, buffered.Reader)
		_ = target.Close()
	}()
	_, _ = io.Copy(client, br)
	_ = client.Close()
	_ = target.Close()
	<-done
}
