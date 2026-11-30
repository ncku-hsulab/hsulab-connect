package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Traefik HTTP_ROUTE handling (design section 4.4). Traefik sends the visitor's request to the
// relay's plain-HTTP ClusterIP listener with header X-HsuLab-Route. The relay strips that header,
// checks the route, and splices the HTTP/1.1 bytes, including a WebSocket upgrade, to the machine.
const (
	routeHeader       = "X-HsuLab-Route"
	routeHeadLimit    = 16 << 10
	routeHeadTimeout  = 10 * time.Second
	routeIDMaxLength  = 128
	routeHeadReadSize = 4 << 10
)

// errHeadTooLarge is returned when the request head exceeds routeHeadLimit.
var errHeadTooLarge = errors.New("relay: request head too large")

// routeConn is the Traefik side of a route pipe. Reads go through the buffered reader, which may
// already hold the first body bytes.
type routeConn struct {
	net.Conn
	r io.Reader
}

func (c *routeConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveRoutes accepts Traefik connections on the plain-HTTP listener.
func (r *Relay) serveRoutes(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go r.handleRouteConn(ctx, conn)
	}
}

// handleRouteConn serves one Traefik connection. The stream is bound to the route of the first
// request, and the relay forces Connection: close on plain requests, so a connection can never
// carry a second request for another route.
func (r *Relay) handleRouteConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(routeHeadTimeout))
	br := bufio.NewReaderSize(conn, routeHeadReadSize)
	head, routeID, err := readRouteHead(br)
	if err != nil {
		writeStatus(conn, "400 Bad Request")
		_ = conn.Close()
		r.refuse(refuseHeader)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	rt, svc, found, exists := r.dir.routeTarget(routeID)
	switch {
	case !exists:
		writeStatus(conn, "404 Not Found")
		_ = conn.Close()
		r.refuse("route_unknown")
		return
	case !found || !svc.publicRoute:
		writeStatus(conn, "403 Forbidden")
		_ = conn.Close()
		r.refuse("route_not_public")
		return
	case !r.hub.isOnline(rt.machineID):
		writeStatus(conn, "503 Service Unavailable")
		_ = conn.Close()
		r.refuse(refuseTargetOffline)
		return
	}

	if !hasUpgradeHeaders(head) {
		head = withConnectionClose(head)
	}
	client := &routeConn{Conn: conn, r: br}
	p := &pipe{
		machineID: rt.machineID,
		routeID:   routeID,
		kind:      controlv1.StreamHeader_KIND_HTTP_ROUTE,
		client:    client,
		sessionID: uuid.NewString(),
	}
	header := &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_HTTP_ROUTE, RouteId: routeID}
	r.startRoutePipe(ctx, p, header, head)
}

// startRoutePipe is startPipe for HTTP_ROUTE: the rewritten request head goes to the target before
// the splice starts. A refusal before the target is open answers Traefik with 503.
func (r *Relay) startRoutePipe(ctx context.Context, p *pipe, header *controlv1.StreamHeader, head []byte) {
	if err := r.hub.reservePipe(p); err != nil {
		writeStatus(p.client, "503 Service Unavailable")
		_ = p.client.Close()
		r.refuse(refuseStreamLimit)
		return
	}
	t, tc, err := r.openTarget(ctx, p.machineID, header)
	if err != nil {
		r.hub.releasePipe(p)
		writeStatus(p.client, "503 Service Unavailable")
		_ = p.client.Close()
		r.refuse(refuseTargetOpen)
		return
	}
	p.targetCarrier = tc
	if !p.setTarget(t) {
		_ = t.Close()
		r.hub.releasePipe(p)
		return
	}
	if _, err := t.Write(head); err != nil {
		p.cut("head_write")
		r.hub.releasePipe(p)
		return
	}
	r.metrics.opened.Inc(p.kind.String())
	r.runPipe(p)
}

// readRouteHead reads the request head through the blank line. It returns the head with the
// X-HsuLab-Route header removed, and the route ID.
func readRouteHead(br *bufio.Reader) ([]byte, string, error) {
	var out bytes.Buffer
	routeID := ""
	total := 0
	first := true
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return nil, "", errHeadTooLarge
			}
			return nil, "", err
		}
		total += len(line)
		if total > routeHeadLimit {
			return nil, "", errHeadTooLarge
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if first {
			first = false
			if !bytes.Contains(trimmed, []byte(" HTTP/1.")) {
				return nil, "", errors.New("relay: not an HTTP/1.x request")
			}
			out.Write(line)
			continue
		}
		if len(trimmed) == 0 {
			out.Write(line)
			break
		}
		name, value, ok := strings.Cut(string(trimmed), ":")
		if !ok {
			return nil, "", errors.New("relay: malformed header line")
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, routeHeader) {
			if routeID != "" {
				return nil, "", errors.New("relay: duplicate route header")
			}
			if value == "" || len(value) > routeIDMaxLength {
				return nil, "", errors.New("relay: invalid route header")
			}
			routeID = value
			continue
		}
		out.Write(line)
	}
	if routeID == "" {
		return nil, "", errors.New("relay: route header missing")
	}
	return out.Bytes(), routeID, nil
}

// hasUpgradeHeaders reports whether the head carries both Upgrade and Connection: upgrade.
func hasUpgradeHeaders(head []byte) bool {
	var hasUpgrade, hasConnUpgrade bool
	for _, line := range strings.Split(string(head), "\n") {
		name, value, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if strings.EqualFold(name, "Upgrade") && value != "" {
			hasUpgrade = true
		}
		if strings.EqualFold(name, "Connection") && containsToken(value, "upgrade") {
			hasConnUpgrade = true
		}
	}
	return hasUpgrade && hasConnUpgrade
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

// withConnectionClose removes Connection headers from a request head and adds Connection: close
// before the blank line, so that the target closes after one response.
func withConnectionClose(head []byte) []byte {
	lines := bytes.SplitAfter(head, []byte("\n"))
	var out bytes.Buffer
	for i, line := range lines {
		if len(line) == 0 {
			continue
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if i > 0 && len(trimmed) == 0 {
			out.WriteString("Connection: close\r\n")
			out.Write(line)
			continue
		}
		name, _, ok := bytes.Cut(trimmed, []byte(":"))
		if ok && bytes.EqualFold(bytes.TrimSpace(name), []byte("Connection")) {
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

// writeStatus answers Traefik with a bodiless error response and closes the request.
func writeStatus(w io.Writer, status string) {
	_, _ = io.WriteString(w, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// CloseWrite half-closes the Traefik connection, or closes it when half-close is unsupported.
func (c *routeConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
