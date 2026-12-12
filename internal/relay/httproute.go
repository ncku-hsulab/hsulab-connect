package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Traefik HTTP_ROUTE handling (design section 4.4). Traefik sends the visitor's request to the relay's plain-HTTP
// listener with the header X-HsuLab-Route. The relay strips that header and resolves the route of each request
// separately. A plain request goes to the target as one HTTP/1.1 request on its own stream; an upgrade (WebSocket)
// is spliced. The Traefik connection never carries a second request: keep-alives are off on this listener, so a
// connection cannot send a request for another route to the wrong machine (PROTOCOL.md 8.x, route connections).
const (
	routeHeader      = "X-HsuLab-Route"
	routeHeadTimeout = 10 * time.Second
	routeHeadLimit   = 16 << 10
	routeIDMaxLength = 128
)

// routeConn is the Traefik side of an upgraded route pipe. Reads go through the buffered reader, which may
// already hold the first bytes after the request head.
type routeConn struct {
	net.Conn
	r io.Reader
}

func (c *routeConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// noClient is the requester side of a plain route pipe. The response is written through the http.ResponseWriter, so
// the pipe has no endpoint of its own to close or to splice.
type noClient struct{}

func (noClient) Read([]byte) (int, error)      { return 0, io.EOF }
func (noClient) Write(p []byte) (int, error)   { return len(p), nil }
func (noClient) Close() error                  { return nil }
func (noClient) CloseWrite() error             { return nil }
func (noClient) SetDeadline(_ time.Time) error { return nil }

// serveRoutes serves Traefik on the plain-HTTP listener until ctx ends or the listener closes.
func (r *Relay) serveRoutes(ctx context.Context, ln net.Listener) {
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.routeRequest(ctx, w, req)
		}),
		ReadHeaderTimeout: routeHeadTimeout,
		MaxHeaderBytes:    routeHeadLimit,
	}
	srv.SetKeepAlivesEnabled(false)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-stop:
		}
	}()
	_ = srv.Serve(ln)
}

// routeRequest answers one request from Traefik. The route is the one this request names, checked now.
func (r *Relay) routeRequest(ctx context.Context, w http.ResponseWriter, req *http.Request) {
	routeID, err := takeRouteHeader(req.Header)
	if err != nil {
		r.refuse(refuseHeader)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rt, svc, found, exists := r.dir.routeTarget(routeID)
	switch {
	case !exists:
		r.refuse("route_unknown")
		http.Error(w, "not found", http.StatusNotFound)
		return
	case !found || !svc.publicRoute:
		r.refuse("route_not_public")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	case !r.hub.isOnline(rt.machineID):
		r.refuse(refuseTargetOffline)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	p := &pipe{
		machineID: rt.machineID,
		routeID:   routeID,
		kind:      controlv1.StreamHeader_KIND_HTTP_ROUTE,
		sessionID: uuid.NewString(),
	}
	header := &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_HTTP_ROUTE, RouteId: routeID}
	if isUpgrade(req) {
		r.routeUpgrade(ctx, w, req, p, header)
		return
	}
	r.routePlain(ctx, w, req, p, header)
}

// routePlain forwards one request on its own target stream and writes the response back.
func (r *Relay) routePlain(ctx context.Context, w http.ResponseWriter, req *http.Request, p *pipe, header *controlv1.StreamHeader) {
	p.client = noClient{}
	if err := r.hub.reservePipe(p); err != nil {
		r.refuse(refusalOfBudget(err))
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer r.hub.releasePipe(p)
	t, tc, err := r.openTarget(ctx, p.machineID, header)
	if err != nil {
		r.refuse(refuseTargetOpen)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer func() { _ = t.Close() }()
	p.targetCarrier = tc
	if !p.setTarget(t) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	forwardRoutePlain(w, req, t, func(body io.Reader) {
		r.countPipeOpened(p)
		_, _ = r.copyPipeDirection(p, w, body, "target_to_requester")
	})
}

// Both ingress paths send exactly one HTTP request on a fresh target
// connection. Byte accounting belongs to the ingress that opened it.
func forwardRoutePlain(w http.ResponseWriter, req *http.Request, t io.ReadWriter, copyBody func(io.Reader)) {
	req.Header.Del("Connection")
	req.Close = true
	if err := req.Write(t); err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	resp, err := readFinalResponse(bufio.NewReader(t), req)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for name, values := range resp.Header {
		if isHopByHop(name) {
			continue
		}
		for _, v := range values {
			if http.CanonicalHeaderKey(name) == "Set-Cookie" {
				v = hostOnlyCookie(v)
			}
			w.Header().Add(name, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	copyBody(resp.Body)
}

// routeUpgrade splices an upgrade request (WebSocket and the like) to its target. The connection is hijacked, so it
// never returns to the request loop and cannot carry a later request.
func (r *Relay) routeUpgrade(ctx context.Context, w http.ResponseWriter, req *http.Request, p *pipe, header *controlv1.StreamHeader) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := r.hub.reservePipe(p); err != nil {
		r.refuse(refusalOfBudget(err))
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	t, tc, err := r.openTarget(ctx, p.machineID, header)
	if err != nil {
		r.hub.releasePipe(p)
		r.refuse(refuseTargetOpen)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		r.hub.releasePipe(p)
		_ = t.Close()
		return
	}
	p.client = &routeConn{Conn: conn, r: brw.Reader}
	p.targetCarrier = tc
	// The target's response head is read and its cookies made host-only before the rest is spliced (audit F11).
	target := &bufferedEndpoint{endpoint: t, r: bufio.NewReaderSize(t, 16<<10)}
	if !p.setTarget(target) {
		r.hub.releasePipe(p)
		_ = t.Close()
		_ = conn.Close()
		return
	}
	if err := req.Write(t); err != nil {
		p.cut("head_write")
		r.hub.releasePipe(p)
		return
	}
	_ = t.SetDeadline(time.Now().Add(targetHeadTimeout))
	if err := copyResponseHeads(conn, target.r); err != nil {
		p.cut("head_read")
		r.hub.releasePipe(p)
		return
	}
	_ = t.SetDeadline(time.Time{})
	r.countPipeOpened(p)
	r.runPipe(p)
}

// bufferedEndpoint is a target whose first bytes (the response head) were read through r.
type bufferedEndpoint struct {
	endpoint
	r *bufio.Reader
}

func (b *bufferedEndpoint) Read(p []byte) (int, error) { return b.r.Read(p) }

// Response head limits of an upgrade route.
const (
	targetHeadTimeout = 30 * time.Second
	maxRouteHeadSize  = 64 << 10
)

// copyResponseHeads copies the target's response heads to w: the 1xx interim heads and the final one (101 or other),
// with every Set-Cookie made host-only. Each head is parsed (net/textproto: folded continuation lines are joined, as
// Traefik and browsers would join them) and written again, one line per header value, so a folded line cannot carry a
// Domain attribute past the rewrite. The bytes after the final head are left in br.
func copyResponseHeads(w io.Writer, br *bufio.Reader) error {
	return copyRouteHeads(w, br, false)
}

func copyRouteHeads(w io.Writer, br *bufio.Reader, requireWebSocket bool) error {
	size := 0
	readLine := func() ([]byte, error) {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		if size += len(line); size > maxRouteHeadSize {
			return nil, errors.New("relay: route response head too large")
		}
		return line, nil
	}
	for {
		line, err := readLine()
		if err != nil {
			return err
		}
		statusLine := strings.TrimRight(string(line), "\r\n")
		f := strings.Fields(statusLine)
		if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") || strings.ContainsAny(statusLine, "\r\n") {
			return errors.New("relay: malformed route response")
		}
		status, _ := strconv.Atoi(f[1])
		var raw []byte
		for {
			line, err := readLine()
			if err != nil {
				return err
			}
			raw = append(raw, line...)
			if strings.TrimRight(string(line), "\r\n") == "" {
				break
			}
		}
		hdr, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw))).ReadMIMEHeader()
		if err != nil {
			return errors.New("relay: malformed route response head")
		}
		final := status < 100 || status >= 200 || status == http.StatusSwitchingProtocols
		if requireWebSocket && final &&
			(status != http.StatusSwitchingProtocols || !containsToken(hdr.Get("Connection"), "upgrade") || !strings.EqualFold(hdr.Get("Upgrade"), "websocket")) {
			return errors.New("gateway: target did not switch to WebSocket")
		}
		var head strings.Builder
		head.WriteString(statusLine + "\r\n")
		names := make([]string, 0, len(hdr))
		for name := range hdr {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, v := range hdr[name] {
				if strings.ContainsAny(v, "\r\n") {
					return errors.New("relay: malformed route response head")
				}
				if name == "Set-Cookie" {
					v = hostOnlyCookie(v)
				}
				head.WriteString(name + ": " + v + "\r\n")
			}
		}
		head.WriteString("\r\n")
		if _, err := io.WriteString(w, head.String()); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// hostOnlyCookie removes the Domain attribute of a Set-Cookie value, so the cookie belongs to the route host alone
// and a route cannot set cookies on hsulab.net, Portal or other apps (audit F11).
func hostOnlyCookie(v string) string {
	parts := strings.Split(v, ";")
	out := parts[:1]
	for _, a := range parts[1:] {
		name, _, _ := strings.Cut(a, "=")
		if strings.EqualFold(strings.TrimSpace(name), "domain") {
			continue
		}
		out = append(out, a)
	}
	return strings.Join(out, ";")
}

// readFinalResponse reads the response to req, skipping 1xx interim responses.
func readFinalResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		_ = resp.Body.Close()
	}
}

// isHopByHop reports whether a response header belongs to the connection, not to the visitor's response.
func isHopByHop(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Connection", "Keep-Alive", "Transfer-Encoding", "Proxy-Connection", "Te", "Trailer", "Upgrade":
		return true
	}
	return false
}

// isUpgrade reports whether the request asks to switch protocols.
func isUpgrade(req *http.Request) bool {
	return req.Header.Get("Upgrade") != "" && containsToken(req.Header.Get("Connection"), "upgrade")
}

// takeRouteHeader removes the route header from h and returns its value. It must occur exactly once.
func takeRouteHeader(h http.Header) (string, error) {
	values := h.Values(routeHeader)
	h.Del(routeHeader)
	if len(values) != 1 {
		return "", errors.New("relay: route header must occur once")
	}
	v := strings.TrimSpace(values[0])
	if v == "" || len(v) > routeIDMaxLength {
		return "", errors.New("relay: invalid route header")
	}
	return v, nil
}

// containsToken reports whether a comma-separated header value contains token (case-insensitive).
// An empty token reports whether the value is non-empty.
func containsToken(value, token string) bool {
	if token == "" {
		return value != ""
	}
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// CloseWrite half-closes the Traefik connection, or closes it when half-close is unsupported.
func (c *routeConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
