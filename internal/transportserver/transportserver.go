// Package transportserver is the relay side of the hsulab-connect/1 transports: the QUIC, TLS over
// TCP and WebSocket listeners, source-address admission, the mTLS identity check and the
// certificate reloader. The client side (dial, race, path and backoff) is the public module
// github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport.
package transportserver

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// Listener accepts sessions on the relay.
type Listener interface {
	// Accept returns the next authenticated session. Admission limits apply before the handshake.
	Accept(ctx context.Context) (transport.Session, error)
	// Addr is the local address the listener is bound to.
	Addr() net.Addr
	// Kind is the transport this listener serves.
	Kind() transport.Kind
	Close() error
}

var (
	errNeedVerifier    = errors.New("transportserver: listener needs a verifier and an admission guard")
	errNeedCertificate = errors.New("transportserver: listener needs a certificate source")
)

// handshakeTimeout bounds the TLS handshake of one TCP connection.
const handshakeTimeout = 5 * time.Second

// quicCodeAuth is the QUIC application error code for a rejected client certificate.
const quicCodeAuth = 0x1001

// serverTLSConfig is the relay's TLS configuration for hsulab-connect/1 over QUIC and TCP. The
// server certificate is obtained per handshake through getCert, so that a reloaded certificate
// is used by new connections without a restart. The client certificate is required, but it is
// checked after the handshake by the caller's PeerVerifier (see peerKeyID), so that failures can
// be attributed to the source address.
func serverTLSConfig(getCert CertFunc) *tls.Config {
	return &tls.Config{
		GetCertificate: getCert,
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{transport.ALPN},
		ClientAuth:     tls.RequireAnyClientCert,
	}
}

// wsServerTLSConfig is the TLS configuration for an HTTPS server that carries the WebSocket path.
// WebSocket upgrades need HTTP/1.1, so ALPN is http/1.1 here, not hsulab-connect/1.
func wsServerTLSConfig(cert tls.Certificate) *tls.Config {
	cfg := serverTLSConfig(StaticCertificate(cert))
	cfg.NextProtos = []string{transport.WebSocketALPN}
	return cfg
}

// addrOf returns the IP of a remote address, unmapped, for admission and penalties.
func addrOf(a net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := a.(type) {
	case *net.TCPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.Addr{}, false
		}
		return ap.Addr().Unmap(), true
	}
	ip4 := ip.To16()
	addr, ok := netip.AddrFromSlice(ip4)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// addrPortOf returns the address and port of a remote address, unmapped. The zero value when the
// address has neither a form netip understands nor a TCP or UDP port.
func addrPortOf(a net.Addr) netip.AddrPort {
	var ip net.IP
	var port int
	switch v := a.(type) {
	case *net.TCPAddr:
		ip, port = v.IP, v.Port
	case *net.UDPAddr:
		ip, port = v.IP, v.Port
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	addr, ok := netip.AddrFromSlice(ip.To16())
	if !ok || port < 0 || port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port))
}
