package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// wsHandshakeTimeout bounds the TLS and HTTP upgrade of the WebSocket transport.
const wsHandshakeTimeout = 10 * time.Second

// wsALPN is the only ALPN the WebSocket path negotiates. WebSocket upgrades run over HTTP/1.1, so
// the relay's HTTPS server offers http/1.1, never hsulab-connect/1.
const wsALPN = "http/1.1"

// dialWS opens wss://…/v1/ws over HTTP/1.1, then runs yamux on the WebSocket's byte stream. The
// proxy environment is honored, because the WebSocket is the transport that works through one.
func dialWS(ctx context.Context, wsURL string, tlsConf *tls.Config) (carrier, error) {
	if wsURL == "" {
		return nil, ErrNoAddress
	}
	if tlsConf == nil {
		return nil, errors.New("transport: WebSocket dial needs a TLS configuration")
	}
	// The WebSocket path is HTTP/1.1. Override ALPN here, so no caller can offer hsulab-connect/1.
	wsConf := tlsConf.Clone()
	wsConf.NextProtos = []string{wsALPN}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     wsConf,
		TLSHandshakeTimeout: wsHandshakeTimeout,
	}
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	// net/http clears NextProtos for WebSocket upgrades, so the configured http/1.1 would never
	// reach the wire. A direct connection therefore does its own TLS handshake. A proxied one
	// cannot, because net/http would run the handshake against the proxy address; it keeps the
	// standard path, and the relay accepts a WebSocket with no ALPN as well.
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err == nil && proxy == nil {
		transport.DialTLSContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialTLSHTTP1(ctx, addr, wsConf)
		}
	}
	client := &http.Client{Transport: transport}
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:      client,
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	nc := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	sess, err := yamux.Client(nc, yamuxConfig())
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return yamuxCarrier{sess}, nil
}

// dialTLSHTTP1 dials addr and completes a TLS handshake with conf, offering the ALPN list in conf.
func dialTLSHTTP1(ctx context.Context, addr string, conf *tls.Config) (net.Conn, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := conf.Clone()
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		c.ServerName = host
	}
	hctx, cancel := context.WithTimeout(ctx, wsHandshakeTimeout)
	defer cancel()
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// WSIdentity returns the key ID of the client behind an upgrade request. The default reads the
// client certificate of the request's own TLS connection. Set another function only when a
// proxy terminates TLS and forwards the identity (not decided for the relay yet).
type WSIdentity func(r *http.Request) (keyID string, err error)

// WSListener serves the WebSocket transport. The relay mounts it on its HTTPS server at
// WebSocketPath. Each upgraded connection becomes a session; the handler stays open until the
// session ends, so the HTTP server keeps the connection.
type WSListener struct {
	addr     net.Addr
	adm      *Admission
	verify   PeerVerifier
	identify WSIdentity

	ctx      context.Context
	cancel   context.CancelFunc
	sessions chan Session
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
		sessions: make(chan Session),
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
	sess, err := yamux.Server(nc, yamuxConfig())
	if err != nil {
		_ = ws.Close(websocket.StatusInternalError, "session setup failed")
		return
	}
	s := &session{kind: KindWS, c: yamuxCarrier{sess}, peer: keyID, remote: remoteAddrPort(r)}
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
func (l *WSListener) Accept(ctx context.Context) (Session, error) {
	select {
	case s := <-l.sessions:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, ErrClosed
	}
}

// Addr is the address of the HTTP server the handler is mounted on.
func (l *WSListener) Addr() net.Addr { return l.addr }

// Kind is KindWS.
func (l *WSListener) Kind() Kind { return KindWS }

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
