package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// The TLS port (443/TCP) serves two protocols that differ only in ALPN: hsulab-connect/1 (yamux,
// handled by pkg/transport) and http/1.1 (the WebSocket path). The front end reads the first TLS
// record without decrypting it, picks the listener from the offered ALPN values, and replays the
// bytes so that the chosen TLS stack sees the whole ClientHello.

// clientHelloTimeout bounds how long a peer may take to send its ClientHello.
const clientHelloTimeout = 5 * time.Second

// tlsRecordHandshake is the TLS record type of a handshake message.
const tlsRecordHandshake = 0x16

// tlsExtALPN is the application_layer_protocol_negotiation extension type.
const tlsExtALPN = 16

// errNoClientHello is returned when the first record is not a ClientHello with ALPN data.
var errNoClientHello = errors.New("relay: first TLS record is not a ClientHello")

// errBadClientHello is returned for a malformed ClientHello.
var errBadClientHello = errors.New("relay: malformed ClientHello")

// chanListener feeds connections chosen by the front end to a server that calls Accept.
type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: addr}
}

// Accept returns the next connection pushed by the front end.
func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept.
func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr is the address of the TLS port.
func (l *chanListener) Addr() net.Addr { return l.addr }

// push hands a connection to Accept, or closes it when the listener is gone.
func (l *chanListener) push(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.done:
		_ = c.Close()
	}
}

// replayConn returns the bytes that were read while peeking, then the rest of the connection.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// frontLoop accepts TCP connections on the TLS port and routes them by ALPN.
func (r *Relay) frontLoop() {
	for {
		raw, err := r.rawLn.Accept()
		if err != nil {
			return
		}
		go r.routeByALPN(raw)
	}
}

// routeByALPN reads an optional PROXY header, peeks the ClientHello and gives the connection to the
// transport or WebSocket server. The client address the header names is what admission and logs use.
func (r *Relay) routeByALPN(raw net.Conn) {
	_ = raw.SetReadDeadline(time.Now().Add(clientHelloTimeout))
	conn, err := resolveProxy(raw, r.cfg.ProxyTrusted)
	if err != nil {
		r.metrics.handshakeFail.Inc("proxy_header")
		_ = raw.Close()
		return
	}
	alpn, replay, err := peekClientHello(conn)
	if err != nil {
		r.metrics.handshakeFail.Inc("client_hello")
		_ = raw.Close()
		return
	}
	_ = replay.SetReadDeadline(time.Time{})
	// A client that offers no ALPN at all is an HTTP/1.1 client by convention (the Go HTTP client
	// does this when it has a custom transport). The WebSocket server only serves /v1/ws, so routing
	// such connections there adds no new endpoint.
	switch {
	case containsString(alpn, transport.ALPN):
		r.tcpInner.push(replay)
	case len(alpn) == 0 || containsString(alpn, "http/1.1"):
		r.wsInner.push(replay)
	default:
		r.log.Debug("no supported ALPN", "offered", strings.Join(alpn, ","))
		r.metrics.handshakeFail.Inc("alpn")
		_ = raw.Close()
	}
}

// peekClientHello reads the first TLS record of conn and returns the ALPN values the client offers,
// plus a connection that replays the bytes read.
func peekClientHello(conn net.Conn) ([]string, net.Conn, error) {
	var seen bytes.Buffer
	tee := io.TeeReader(conn, &seen)
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(tee, hdr); err != nil {
		return nil, nil, err
	}
	if hdr[0] != tlsRecordHandshake {
		return nil, nil, errNoClientHello
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n == 0 || n > 16384 {
		return nil, nil, errBadClientHello
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(tee, body); err != nil {
		return nil, nil, err
	}
	protos, err := parseALPN(body)
	if err != nil {
		return nil, nil, err
	}
	rc := &replayConn{Conn: conn, r: io.MultiReader(bytes.NewReader(seen.Bytes()), conn)}
	return protos, rc, nil
}

// parseALPN extracts the ALPN protocol names from a handshake record body.
func parseALPN(record []byte) ([]string, error) {
	// Handshake header: type 1 (ClientHello), uint24 length.
	if len(record) < 4 || record[0] != 0x01 {
		return nil, errNoClientHello
	}
	hlen := int(record[1])<<16 | int(record[2])<<8 | int(record[3])
	if hlen > len(record)-4 {
		return nil, errBadClientHello
	}
	r := &hsReader{b: record[4 : 4+hlen]}
	r.skip(2 + 32)  // legacy_version, random
	r.skip(r.u8())  // legacy_session_id
	r.skip(r.u16()) // cipher_suites
	r.skip(r.u8())  // legacy_compression_methods
	if r.err != nil {
		return nil, errBadClientHello
	}
	if len(r.b) == 0 {
		return nil, nil // no extensions, so no ALPN
	}
	exts := &hsReader{b: r.take(r.u16())}
	if r.err != nil {
		return nil, errBadClientHello
	}
	for len(exts.b) > 0 {
		typ := exts.u16()
		data := &hsReader{b: exts.take(exts.u16())}
		if exts.err != nil {
			return nil, errBadClientHello
		}
		if typ != tlsExtALPN {
			continue
		}
		list := &hsReader{b: data.take(data.u16())}
		var protos []string
		for len(list.b) > 0 {
			name := list.take(list.u8())
			if list.err != nil {
				return nil, errBadClientHello
			}
			protos = append(protos, string(name))
		}
		return protos, nil
	}
	return nil, nil
}

// hsReader reads length-prefixed TLS vectors with bounds checks. The first error is kept.
type hsReader struct {
	b   []byte
	err error
}

func (h *hsReader) take(n int) []byte {
	if h.err != nil || n < 0 || n > len(h.b) {
		h.err = errBadClientHello
		return nil
	}
	out := h.b[:n]
	h.b = h.b[n:]
	return out
}

func (h *hsReader) skip(n int) { _ = h.take(n) }

func (h *hsReader) u8() int {
	b := h.take(1)
	if len(b) != 1 {
		return 0
	}
	return int(b[0])
}

func (h *hsReader) u16() int {
	b := h.take(2)
	if len(b) != 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// goodbyeEnvelope builds a Goodbye message. Retryable reasons carry the retry hint (retryHintMS), so that a
// client waits instead of treating the refusal as a broken relay.
func goodbyeEnvelope(reason string, hintMS uint32) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_Goodbye{Goodbye: &controlv1.Goodbye{
		Reason: reason, RetryAfterMs: hintMS,
	}}}
}

// retryHintMS is the wait a client should use after a retryable Goodbye, or zero when the reason is final. fleet is
// how many carriers this relay is turning away at once (every carrier at a shutdown); while it is not ready, the
// refusals since it started stand for the fleet that is coming back.
func (r *Relay) retryHintMS(reason string, fleet int) uint32 {
	switch reason {
	case goodbyeNotReady:
		fleet = max(fleet, int(r.notReadyRefused.Add(1)))
	case goodbyeShutdown:
	default:
		return 0
	}
	spread := min(max(fleet*retryPerCarrierMS, retryMinSpreadMS), retryMaxSpreadMS)
	return uint32(retryMinMS + rand.IntN(spread)) //nolint:gosec // jitter, not security; bounded by retryMaxSpreadMS
}
