package transportserver

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// TunnelListener serves the WebSocket tunnel (PROTOCOL.md 8.1a) on a plain-HTTP listener behind a TLS-ending proxy
// (apps-wan Traefik). The outer request carries no identity: after the upgrade the client runs TLS 1.3 inside the
// WebSocket with the relay's tunnel certificate and its own client certificate, exactly as on TCP, and only then does
// yamux start. A connection that does not finish the inner handshake within transport.TunnelHandshakeTimeout is
// closed and counts as a failed handshake for its source.
type TunnelListener struct {
	addr     net.Addr
	conf     *tls.Config
	opts     TunnelOptions
	ctx      context.Context
	cancel   context.CancelFunc
	sessions chan transport.Session
}

// TunnelOptions are the collaborators of a TunnelListener.
type TunnelOptions struct {
	// GetCertificate is the relay's tunnel certificate (signed by the pinned tunnel CA).
	GetCertificate CertFunc
	// Verify checks the client key ID after the inner handshake.
	Verify PeerVerifier
	// Admission rate-limits upgrades per source and penalizes failed inner handshakes.
	Admission *Admission
	// ClientIP is the client address of a request (the trusted proxy's X-Forwarded-For).
	ClientIP func(*http.Request) netip.Addr
	// Acquire takes a pending slot for ip until the inner handshake ends; false refuses the upgrade. Nil means no
	// bound.
	Acquire func(ip netip.Addr) (release func(), ok bool)
	// HandshakeTimeout bounds the inner handshake; zero means transport.TunnelHandshakeTimeout.
	HandshakeTimeout time.Duration
	// Event counts an outcome: TunnelOpened or one of the Tunnel* failure reasons. Nil ignores them.
	Event func(result string)
}

// Tunnel outcomes passed to TunnelOptions.Event.
const (
	TunnelOpened    = "opened"
	TunnelAdmission = "admission"
	TunnelPending   = "pending"
	TunnelUpgrade   = "upgrade"
	TunnelTimeout   = "timeout"
	TunnelInnerTLS  = "inner_tls"
	TunnelIdentity  = "identity"
)

var _ Listener = (*TunnelListener)(nil)

// NewTunnelListener returns a tunnel listener. addr is the address of the HTTP server it is mounted on.
func NewTunnelListener(addr net.Addr, opts TunnelOptions) (*TunnelListener, error) {
	if opts.Verify == nil || opts.Admission == nil || opts.ClientIP == nil {
		return nil, errNeedVerifier
	}
	if opts.GetCertificate == nil {
		return nil, errNeedCertificate
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &TunnelListener{
		addr:     addr,
		conf:     serverTLSConfig(opts.GetCertificate),
		opts:     opts,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(chan transport.Session),
	}, nil
}

// Handler serves only GET transport.TunnelPath; every other request is 404, so the listener offers nothing without
// the inner mutual TLS.
func (l *TunnelListener) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+transport.TunnelPath, l.serveTunnel)
	return mux
}

func (l *TunnelListener) event(result string) {
	if l.opts.Event != nil {
		l.opts.Event(result)
	}
}

func (l *TunnelListener) serveTunnel(w http.ResponseWriter, r *http.Request) {
	ip := l.opts.ClientIP(r)
	if err := l.opts.Admission.Admit(ip); err != nil {
		l.event(TunnelAdmission)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	release := func() {}
	if l.opts.Acquire != nil {
		rel, ok := l.opts.Acquire(ip)
		if !ok {
			l.event(TunnelPending)
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		release = rel
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		release()
		l.event(TunnelUpgrade)
		return
	}
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	sess, keyID, reason := l.handshake(nc, ip)
	release()
	if sess == nil {
		l.event(reason)
		return
	}
	l.event(TunnelOpened)
	s := transport.NewYamuxSession(transport.KindWSTunnel, sess, keyID, netip.AddrPortFrom(ip, 0))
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

// handshake runs the inner TLS within transport.TunnelHandshakeTimeout and starts yamux. On failure the connection is
// closed, the source is penalized and the reason is returned.
func (l *TunnelListener) handshake(nc net.Conn, ip netip.Addr) (*yamux.Session, string, string) {
	fail := func(reason string) (*yamux.Session, string, string) {
		l.opts.Admission.Failed(ip)
		_ = nc.Close()
		return nil, "", reason
	}
	conn := tls.Server(nc, l.conf)
	timeout := l.opts.HandshakeTimeout
	if timeout <= 0 {
		timeout = transport.TunnelHandshakeTimeout
	}
	hctx, cancel := context.WithTimeout(l.ctx, timeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
			return fail(TunnelTimeout)
		}
		return fail(TunnelInnerTLS)
	}
	keyID, err := peerKeyID(conn.ConnectionState())
	if err == nil {
		err = l.opts.Verify(keyID)
	}
	if err == nil {
		err = transport.CheckALPN(conn.ConnectionState())
	}
	if err != nil {
		return fail(TunnelIdentity)
	}
	sess, err := yamux.Server(conn, transport.YamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, "", TunnelInnerTLS
	}
	return sess, keyID, ""
}

// Accept returns the next tunnel session that completed the inner handshake.
func (l *TunnelListener) Accept(ctx context.Context) (transport.Session, error) {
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
func (l *TunnelListener) Addr() net.Addr { return l.addr }

// Kind is transport.KindWSTunnel.
func (l *TunnelListener) Kind() transport.Kind { return transport.KindWSTunnel }

// Close ends the listener, pending handshakes and the sessions that handlers are holding open.
func (l *TunnelListener) Close() error {
	l.cancel()
	return nil
}
