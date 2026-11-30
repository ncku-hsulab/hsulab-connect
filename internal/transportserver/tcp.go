package transportserver

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"

	"github.com/hashicorp/yamux"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// TCPListener accepts TLS over TCP (hsulab-connect/1) and runs yamux on each connection. Each
// connection is admitted, handshaken and checked in its own goroutine, so a slow client cannot
// delay the others.
type TCPListener struct {
	ln       net.Listener
	conf     *tls.Config
	adm      *Admission
	verify   PeerVerifier
	ctx      context.Context
	cancel   context.CancelFunc
	sessions chan transport.Session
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
		sessions: make(chan transport.Session),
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
		err = transport.CheckALPN(conn.ConnectionState())
	}
	if err != nil {
		l.adm.Failed(ip)
		_ = conn.Close()
		return
	}
	sess, err := yamux.Server(conn, transport.YamuxConfig())
	if err != nil {
		_ = conn.Close()
		return
	}
	s := transport.NewYamuxSession(transport.KindTCP, sess, keyID, addrPortOf(raw.RemoteAddr()))
	select {
	case l.sessions <- s:
	case <-l.ctx.Done():
		_ = s.Close()
	}
}

// Accept returns the next authenticated session.
func (l *TCPListener) Accept(ctx context.Context) (transport.Session, error) {
	select {
	case s := <-l.sessions:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		return nil, transport.ErrClosed
	}
}

// Addr is the TCP address the listener is bound to.
func (l *TCPListener) Addr() net.Addr { return l.ln.Addr() }

// Kind is transport.KindTCP.
func (l *TCPListener) Kind() transport.Kind { return transport.KindTCP }

// Close stops accepting and aborts pending handshakes. Established sessions are not closed.
func (l *TCPListener) Close() error {
	l.cancel()
	err := l.ln.Close()
	l.wg.Wait()
	return err
}
