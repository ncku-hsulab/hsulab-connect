package transportserver

import (
	"context"
	"net"
	"net/http"
	"net/netip"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// WSIdentity returns the key ID of the client behind an upgrade request. The default reads the
// client certificate of the request's own TLS connection. Set another function only when a
// proxy terminates TLS and forwards the identity (not decided for the relay yet).
type WSIdentity func(r *http.Request) (keyID string, err error)

// WSListener serves the WebSocket transport. The relay mounts it on its HTTPS server at
// transport.WebSocketPath. Each upgraded connection becomes a session; the handler stays open until
// the session ends, so the HTTP server keeps the connection.
type WSListener struct {
	addr     net.Addr
	adm      *Admission
	verify   PeerVerifier
	identify WSIdentity
	ctx      context.Context
	cancel   context.CancelFunc
	sessions chan transport.Session
}

var (
	_ Listener     = (*WSListener)(nil)
	_ http.Handler = (*WSListener)(nil)
)

// NewWSListener returns a WebSocket listener. addr is the address of the HTTP server it is
// mounted on, for Addr. identify nil means the TLS client certificate.
func NewWSListener(addr net.Addr, adm *Admission, verify PeerVerifier, identify WSIdentity) (*WSListener, error) {
	if verify == nil || adm == nil {
		return nil, errNeedVerifier
	}
	if identify == nil {
		identify = tlsIdentity
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &WSListener{
		addr:     addr,
		adm:      adm,
		verify:   verify,
		identify: identify,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(chan transport.Session),
	}, nil
}

func tlsIdentity(r *http.Request) (string, error) {
	if r.TLS == nil {
		return "", ErrNoPeerCertificate
	}
	return peerKeyID(*r.TLS)
}

// ServeHTTP admits the client, checks its identity and upgrades the connection. Refused
// requests get a plain HTTP error before any WebSocket frame is sent.
func (l *WSListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, ok := remoteIP(r)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := l.adm.Admit(ip); err != nil {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	keyID, err := l.identify(r)
	if err == nil {
		err = l.verify(keyID)
	}
	if err != nil {
		l.adm.Failed(ip)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	sess, err := yamux.Server(nc, transport.YamuxConfig())
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "session setup failed")
		return
	}
	s := transport.NewYamuxSession(transport.KindWS, sess, keyID, remoteAddrPort(r))
	select {
	case l.sessions <- s:
	case <-r.Context().Done():
		_ = s.Close()
		return
	case <-l.ctx.Done():
		_ = s.Close()
		return
	}
	select {
	case <-s.Done():
	case <-l.ctx.Done():
		_ = s.Close()
	}
}

// Accept returns the next upgraded, authenticated session.
func (l *WSListener) Accept(ctx context.Context) (transport.Session, error) {
	select {
	case s := <-l.sessions:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, transport.ErrClosed
	}
}

// Addr is the address of the HTTP server the handler is mounted on.
func (l *WSListener) Addr() net.Addr { return l.addr }

// Kind is transport.KindWS.
func (l *WSListener) Kind() transport.Kind { return transport.KindWS }

// Close ends the listener and the sessions that handlers are holding open.
func (l *WSListener) Close() error {
	l.cancel()
	return nil
}

// remoteAddrPort parses the client address of a request, unmapped. The zero value when it is not
// an address and port.
func remoteAddrPort(r *http.Request) netip.AddrPort {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// remoteIP parses the client address of a request.
func remoteIP(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}
