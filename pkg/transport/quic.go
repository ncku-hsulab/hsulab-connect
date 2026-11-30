package transport

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/quic-go/quic-go"
)

// dialQUIC opens a QUIC connection to addr and returns it as a carrier.
func dialQUIC(ctx context.Context, addr string, tlsConf *tls.Config) (carrier, error) {
	if addr == "" {
		return nil, ErrNoAddress
	}
	conn, err := quic.DialAddr(ctx, addr, tlsConf, quicConfig())
	if err != nil {
		return nil, err
	}
	return quicCarrier{conn}, nil
}

// QUICListener accepts hsulab-connect/1 sessions over QUIC on one UDP socket.
type QUICListener struct {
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
	cfg := quicConfig()
	cfg.GetConfigForClient = func(info *quic.ClientInfo) (*quic.Config, error) {
		ip, ok := addrOf(info.RemoteAddr)
		if !ok {
			return nil, ErrRateLimited
		}
		if err := adm.Admit(ip); err != nil {
			return nil, err
		}
		return quicConfig(), nil
	}
	ln, err := quic.Listen(pc, serverTLSConfig(getCert), cfg)
	if err != nil {
		return nil, err
	}
	return &QUICListener{ln: ln, adm: adm, verify: verify}, nil
}

// Accept returns the next connection whose client certificate verifies. Connections that fail
// the check are closed and their source address is penalized.
func (l *QUICListener) Accept(ctx context.Context) (Session, error) {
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
		return &session{kind: KindQUIC, c: quicCarrier{conn}, peer: keyID, remote: addrPortOf(conn.RemoteAddr())}, nil
	}
}

// Addr is the UDP address the listener is bound to.
func (l *QUICListener) Addr() net.Addr { return l.ln.Addr() }

// Kind is KindQUIC.
func (l *QUICListener) Kind() Kind { return KindQUIC }

// Close stops accepting. Sessions already returned by Accept stay open until their owner closes them.
func (l *QUICListener) Close() error { return l.ln.Close() }

// quicCodeAuth is the QUIC application error code for a rejected client certificate.
const quicCodeAuth = 0x1001
