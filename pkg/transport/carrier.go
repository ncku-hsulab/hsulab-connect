package transport

import (
	"context"
	"net"
	"net/netip"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// carrier is one live connection of a single transport: a QUIC connection, or a yamux session
// over TLS (TCP) or over a WebSocket. Session and Path are built on carriers.
type carrier interface {
	openStream(ctx context.Context) (Stream, error)
	acceptStream(ctx context.Context) (Stream, error)
	// done is closed when the carrier ends for any reason.
	done() <-chan struct{}
	close() error
}

// quicCarrier is a QUIC connection. Each stream is one bidirectional QUIC stream.
type quicCarrier struct{ conn *quic.Conn }

func (c quicCarrier) openStream(ctx context.Context) (Stream, error) {
	s, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return quicStream{s}, nil
}

func (c quicCarrier) acceptStream(ctx context.Context) (Stream, error) {
	s, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return quicStream{s}, nil
}

func (c quicCarrier) done() <-chan struct{} { return c.conn.Context().Done() }

func (c quicCarrier) close() error { return c.conn.CloseWithError(0, "closed") }

// yamuxCarrier is a yamux session over TLS (TCP) or over a WebSocket.
type yamuxCarrier struct{ sess *yamux.Session }

func (c yamuxCarrier) openStream(ctx context.Context) (Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := c.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	return yamuxStream{s}, nil
}

func (c yamuxCarrier) acceptStream(ctx context.Context) (Stream, error) {
	s, err := c.sess.AcceptStreamWithContext(ctx)
	if err != nil {
		return nil, err
	}
	return yamuxStream{s}, nil
}

func (c yamuxCarrier) done() <-chan struct{} { return c.sess.CloseChan() }

func (c yamuxCarrier) close() error { return c.sess.Close() }

// quicStream adapts a QUIC stream to Stream. QUIC's Close only closes the write side, so Close
// also stops reading, which releases the stream in both directions.
type quicStream struct{ *quic.Stream }

var _ Stream = quicStream{}

func (s quicStream) CloseWrite() error { return s.Stream.Close() }

func (s quicStream) Close() error {
	err := s.Stream.Close()
	s.CancelRead(0)
	return err
}

// yamuxStream adapts a yamux stream to Stream. yamux Close is a half-close (FIN).
type yamuxStream struct{ *yamux.Stream }

var _ Stream = yamuxStream{}

func (s yamuxStream) CloseWrite() error { return s.Close() }

// session is a Session over a single carrier. The relay's listeners return these.
type session struct {
	kind   Kind
	c      carrier
	peer   string
	remote netip.AddrPort
}

var _ Session = (*session)(nil)

func (s *session) Kind() Kind { return s.kind }

func (s *session) OpenStream(ctx context.Context) (Stream, error) { return s.c.openStream(ctx) }

func (s *session) AcceptStream(ctx context.Context) (Stream, error) { return s.c.acceptStream(ctx) }

func (s *session) PeerKeyID() string { return s.peer }

// RemoteAddr is the peer address the listener recorded before the handshake.
func (s *session) RemoteAddr() netip.AddrPort { return s.remote }

func (s *session) Done() <-chan struct{} { return s.c.done() }

func (s *session) Close() error { return s.c.close() }

// addrOf returns the IP of a remote address, unmapped, for admission and penalties.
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
