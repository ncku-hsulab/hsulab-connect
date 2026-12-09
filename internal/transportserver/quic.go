package transportserver

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/quic-go/quic-go"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// QUICListener accepts hsulab-connect/1 sessions over QUIC on one UDP socket.
type QUICListener struct {
	tr     *quic.Transport
	ln     *quic.Listener
	adm    *Admission
	verify PeerVerifier
}

var _ Listener = (*QUICListener)(nil)

// ListenQUIC serves QUIC on pc with a fixed server certificate. See ListenQUICWithCert.
func ListenQUIC(pc net.PacketConn, cert tls.Certificate, verify PeerVerifier, adm *Admission) (*QUICListener, error) {
	return ListenQUICWithCert(pc, StaticCertificate(cert), verify, adm)
}

// ListenQUICWithCert serves QUIC on pc. The server certificate is taken from getCert on each
// handshake, for example CertReloader.GetCertificate. Each new connection is admitted by adm before
// its handshake. After the handshake the client certificate is checked with verify. A failed check
// blocks the source address through adm, so QUIC and TCP share one penalty table.
func ListenQUICWithCert(pc net.PacketConn, getCert CertFunc, verify PeerVerifier, adm *Admission) (*QUICListener, error) {
	if verify == nil || adm == nil {
		return nil, errNeedVerifier
	}
	if getCert == nil {
		return nil, errNeedCertificate
	}
	cfg := transport.QUICConfig()
	cfg.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		// Only a source address proven by a Retry or NEW_TOKEN round trip reaches admission, so spoofed Initials
		// never create admission state or cost a certificate signature (audit F2).
		if !info.AddrVerified {
			adm.stats.Unverified.Add(1)
			return nil, ErrRateLimited
		}
		ip, ok := addrOf(info.RemoteAddr)
		if !ok {
			return nil, ErrRateLimited
		}
		if err := adm.Admit(ip); err != nil {
			return nil, err
		}
		return transport.QUICConfig(), nil
	}
	// Every new connection without a valid token first goes through a stateless Retry (RFC 9000 8.1.2).
	tr := &quic.Transport{Conn: pc, VerifySourceAddress: func(net.Addr) bool {
		// Called once for each Initial without a valid token: the transport answers it with a Retry.
		adm.stats.QUICRetries.Add(1)
		return true
	}}
	ln, err := tr.Listen(serverTLSConfig(getCert), cfg)
	if err != nil {
		return nil, err
	}
	return &QUICListener{tr: tr, ln: ln, adm: adm, verify: verify}, nil
}

// Accept returns the next connection whose client certificate verifies. Connections that fail
// the check are closed and their source address is penalized.
func (l *QUICListener) Accept(ctx context.Context) (transport.Session, error) {
	for {
		conn, err := l.ln.Accept(ctx)
		if err != nil {
			return nil, err
		}
		keyID, err := peerKeyID(conn.ConnectionState().TLS)
		if err == nil {
			err = l.verify(keyID)
		}
		if err != nil {
			if ip, ok := addrOf(conn.RemoteAddr()); ok {
				l.adm.Failed(ip)
			}
			_ = conn.CloseWithError(quicCodeAuth, "mTLS check failed")
			continue
		}
		return transport.NewQUICSession(conn, keyID, addrPortOf(conn.RemoteAddr())), nil
	}
}

// Addr is the UDP address the listener is bound to.
func (l *QUICListener) Addr() net.Addr { return l.ln.Addr() }

// Kind is transport.KindQUIC.
func (l *QUICListener) Kind() transport.Kind { return transport.KindQUIC }

// Close stops accepting. Sessions already returned by Accept stay open until their owner closes them.
func (l *QUICListener) Close() error {
	err := l.ln.Close()
	// The transport does not close pc, which belongs to the caller.
	if terr := l.tr.Close(); err == nil {
		err = terr
	}
	return err
}
