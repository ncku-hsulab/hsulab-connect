package relay

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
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

// NewGatewayEdge serves trusted ingress requests after forwardAuth. The
// handler owns no carrier or network dialer. It cannot fall back to the
// relay's HTTP_ROUTE path. The caller supplies a private HTTP/1 listener.
func NewGatewayEdge(resolve GatewayResolver, dial GatewayDial) http.Handler {
	// Use the relay's public and machine budgets without opening listeners.
	budgets := newHub(&Relay{cfg: DefaultConfig()})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Connection", "close")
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
		p := &pipe{machineID: rt.MachineID, routeID: id, kind: controlv1.StreamHeader_KIND_HTTP_ROUTE}
		if err := budgets.reservePipe(p); err != nil {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		defer budgets.releasePipe(p)
		rt.serve(w, req, dial, id, port, upgrade)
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

func (rt GatewayRoute) serve(w http.ResponseWriter, req *http.Request, dial GatewayDial, route string, port uint16, upgrade bool) {
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-rt.Done:
			cancel()
		}
	}()
	dialCtx, stopDial := context.WithTimeout(ctx, helloTimeout)
	conn, err := dial(dialCtx, route, rt.MachineID, rt.Service.Name, port)
	expired := dialCtx.Err() != nil
	stopDial()
	if conn != nil {
		defer conn.Close()
	}
	if err != nil || conn == nil || expired || ctx.Err() != nil || rt.approvedPort() != port {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if upgrade {
		gatewayUpgrade(ctx, w, req, conn)
		return
	}
	// A canceled upload must unblock even if Traefik has not finished
	// sending its body. A normal response can stream without a deadline.
	if req.Body != nil && req.Body != http.NoBody {
		stopBody := context.AfterFunc(ctx, func() { _ = req.Body.Close() })
		defer stopBody()
	}
	_ = conn.SetReadDeadline(time.Now().Add(targetHeadTimeout))
	forwardRoutePlain(w, req, conn, func(body io.Reader) {
		_ = conn.SetReadDeadline(time.Time{})
		_, _ = io.Copy(w, body)
	})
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
