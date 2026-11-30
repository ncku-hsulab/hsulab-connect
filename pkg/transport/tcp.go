package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"

	"github.com/hashicorp/yamux"
)

// dialTCP opens TLS 1.3 over TCP to addr and runs yamux on it. The relay sees the TLS stream
// through SNI passthrough, so the client certificate reaches the relay unchanged.
func dialTCP(ctx context.Context, addr string, tlsConf *tls.Config) (carrier, error) {
	if addr == "" {
		return nil, ErrNoAddress
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, tlsConf)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := checkALPN(conn.ConnectionState()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	sess, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return yamuxCarrier{sess}, nil
}

// TCPListener accepts TLS over TCP (hsulab-connect/1) and runs yamux on each connection. Each
// connection is admitted, handshaken and checked in its own goroutine, so a slow client cannot
// delay the others.
type TCPListener struct {
	ln     net.Listener
	conf   *tls.Config
	adm    *Admission
	verify PeerVerifier

	ctx      context.Context
	cancel   context.CancelFunc
	sessions chan Session
	wg       sync.WaitGroup
}

var _ Listener = (*TCPListener)(nil)

// ListenTCP serves TLS 1.3 on ln with a fixed server certificate. See ListenTCPWithCert.
func ListenTCP(ln net.Listener, cert tls.Certificate, verify PeerVerifier, adm *Admission) (*TCPListener, error) {
	return ListenTCPWithCert(ln, StaticCertificate(cert), verify, adm)
}

// ListenTCPWithCert serves TLS 1.3 with the ALPN and client-certificate rules of the relay on ln.
// The server certificate is taken from getCert on each handshake.
func ListenTCPWithCert(ln net.Listener, getCert CertFunc, verify PeerVerifier, adm *Admission) (*TCPListener, error) {
	if verify == nil || adm == nil {
		return nil, errNeedVerifier
	}
	if getCert == nil {
		return nil, errNeedCertificate
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &TCPListener{
		ln:       ln,
		conf:     serverTLSConfig(getCert),
		adm:      adm,
		verify:   verify,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(chan Session),
	}
	l.wg.Add(1)
	go l.acceptLoop()
	return l, nil
}

func (l *TCPListener) acceptLoop() {
	defer l.wg.Done()
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			return
		}
		ip, ok := addrOf(raw.RemoteAddr())
		if !ok {
			_ = raw.Close()
			continue
		}
		if err := l.adm.Admit(ip); err != nil {
			_ = raw.Close()
			continue
		}
		l.wg.Add(1)
		go l.handshake(raw, ip)
	}
}

func (l *TCPListener) handshake(raw net.Conn, ip netip.Addr) {
	defer l.wg.Done()
	conn := tls.Server(raw, l.conf)
	hctx, cancel := context.WithTimeout(l.ctx, handshakeTimeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		l.adm.Failed(ip)
		_ = raw.Close()
		return
	}
	keyID, err := peerKeyID(conn.ConnectionState())
	if err == nil {
		err = l.verify(keyID)
	}
	if err == nil {
		err = checkALPN(conn.ConnectionState())
	}
	if err != nil {
		l.adm.Failed(ip)
		_ = conn.Close()
		return
	}
	sess, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return
	}
	s := &session{kind: KindTCP, c: yamuxCarrier{sess}, peer: keyID, remote: addrPortOf(raw.RemoteAddr())}
	select {
	case l.sessions <- s:
	case <-l.ctx.Done():
		_ = s.Close()
	}
}

// Accept returns the next authenticated session.
func (l *TCPListener) Accept(ctx context.Context) (Session, error) {
	select {
	case s := <-l.sessions:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, ErrClosed
	}
}

// Addr is the TCP address the listener is bound to.
func (l *TCPListener) Addr() net.Addr { return l.ln.Addr() }

// Kind is KindTCP.
func (l *TCPListener) Kind() Kind { return KindTCP }

// Close stops accepting and aborts pending handshakes. Established sessions are not closed.
func (l *TCPListener) Close() error {
	l.cancel()
	err := l.ln.Close()
	l.wg.Wait()
	return err
}
