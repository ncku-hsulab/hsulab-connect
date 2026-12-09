package relay

// PROXY protocol (v1 and v2, HAProxy specification) on the public TCP port. A load balancer in front of
// the relay sends the real client address first. The relay reads that header only from peers inside
// HSULAB_RELAY_PROXY_TRUSTED_CIDRS. A header from any other peer is refused, so a client cannot choose
// its own address. With no trusted CIDRs configured, every PROXY header is refused. A trusted peer must send a
// header (audit F7): without one every client behind the proxy would share the proxy's address, and with it one
// admission bucket and one penalty.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// proxyV2Signature is the fixed 12-byte prefix of a PROXY protocol v2 header.
var proxyV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	proxyV1Prefix = "PROXY "
	// proxyV1MaxLen is the longest v1 line, including CRLF (spec: 107 bytes).
	proxyV1MaxLen = 107
	// proxyV2MaxBody bounds the v2 address block. The spec's largest IPv6 block is 36 bytes; TLV
	// extensions may add more, and anything above this bound is refused.
	proxyV2MaxBody = 512
	// proxyBufferSize holds a whole v1 line and the peeked signature.
	proxyBufferSize = 512
)

var (
	// errProxyUntrusted: a PROXY header arrived from a peer outside the trusted CIDRs.
	errProxyUntrusted = errors.New("relay: PROXY header from an untrusted peer")
	// errProxyMalformed: the PROXY header does not follow the specification.
	errProxyMalformed = errors.New("relay: malformed PROXY header")
	// errProxyRequired: a trusted proxy sent no PROXY header.
	errProxyRequired = errors.New("relay: trusted proxy sent no PROXY header")
)

// proxiedConn serves the bytes after a PROXY header (or the peeked bytes when there was none) and
// reports the client address the header named.
type proxiedConn struct {
	net.Conn
	r      io.Reader
	remote net.Addr
}

func (c *proxiedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// RemoteAddr is the client address: the PROXY header's source, or the peer when there was no header.
func (c *proxiedConn) RemoteAddr() net.Addr { return c.remote }

// resolveProxy consumes a PROXY header if the connection starts with one. It returns the connection
// to serve, whose RemoteAddr is the client address. It must run under a read deadline, because it
// reads from the peer.
func resolveProxy(conn net.Conn, trusted []netip.Prefix) (net.Conn, error) {
	br := bufio.NewReaderSize(conn, proxyBufferSize)
	head, err := br.Peek(len(proxyV2Signature))
	if err != nil {
		return nil, err
	}
	isV2 := bytes.Equal(head, proxyV2Signature)
	isV1 := bytes.HasPrefix(head, []byte(proxyV1Prefix))
	peer, ok := addrPortOfNet(conn.RemoteAddr())
	isTrusted := ok && trustedBy(trusted, peer.Addr())
	if !isV1 && !isV2 {
		// No header: a TLS ClientHello begins with 0x16, which can never be a PROXY signature.
		if isTrusted {
			return nil, errProxyRequired
		}
		return &proxiedConn{Conn: conn, r: br, remote: conn.RemoteAddr()}, nil
	}
	if !isTrusted {
		return nil, errProxyUntrusted
	}
	var remote net.Addr
	if isV2 {
		remote, err = readProxyV2(br, conn.RemoteAddr())
	} else {
		remote, err = readProxyV1(br, conn.RemoteAddr())
	}
	if err != nil {
		return nil, err
	}
	return &proxiedConn{Conn: conn, r: br, remote: remote}, nil
}

// readProxyV1 reads one text line "PROXY TCP4|TCP6 src dst sport dport\r\n" (or UNKNOWN, which keeps the peer).
func readProxyV1(br *bufio.Reader, peer net.Addr) (net.Addr, error) {
	line, err := br.ReadSlice('\n')
	if err != nil || len(line) > proxyV1MaxLen || !bytes.HasSuffix(line, []byte("\r\n")) {
		return nil, errProxyMalformed
	}
	fields := strings.Fields(string(line[:len(line)-2]))
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, errProxyMalformed
	}
	switch fields[1] {
	case "UNKNOWN":
		return peer, nil
	case "TCP4", "TCP6":
		if len(fields) != 6 {
			return nil, errProxyMalformed
		}
		src, err := netip.ParseAddr(fields[2])
		if err != nil {
			return nil, errProxyMalformed
		}
		if _, err := netip.ParseAddr(fields[3]); err != nil {
			return nil, errProxyMalformed
		}
		port, err := strconv.ParseUint(fields[4], 10, 16)
		if err != nil {
			return nil, errProxyMalformed
		}
		if (fields[1] == "TCP4") != src.Is4() {
			return nil, errProxyMalformed
		}
		return tcpAddr(src, uint16(port)), nil
	}
	return nil, errProxyMalformed
}

// readProxyV2 reads the binary header: signature, version and command, family, length, then the block.
func readProxyV2(br *bufio.Reader, peer net.Addr) (net.Addr, error) {
	if _, err := br.Discard(len(proxyV2Signature)); err != nil {
		return nil, errProxyMalformed
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, errProxyMalformed
	}
	if hdr[0]>>4 != 2 {
		return nil, errProxyMalformed
	}
	command := hdr[0] & 0x0F
	length := int(binary.BigEndian.Uint16(hdr[2:4]))
	if length > proxyV2MaxBody {
		return nil, errProxyMalformed
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, errProxyMalformed
	}
	switch command {
	case 0x00: // LOCAL: the connection is the relay's own (health checks); keep the peer.
		return peer, nil
	case 0x01: // PROXY
	default:
		return nil, errProxyMalformed
	}
	switch hdr[1] {
	case 0x11: // TCP over IPv4: 4+4 address bytes, 2+2 ports.
		if len(body) < 12 {
			return nil, errProxyMalformed
		}
		return tcpAddr(netip.AddrFrom4([4]byte(body[0:4])), binary.BigEndian.Uint16(body[8:10])), nil
	case 0x21: // TCP over IPv6: 16+16 address bytes, 2+2 ports.
		if len(body) < 36 {
			return nil, errProxyMalformed
		}
		return tcpAddr(netip.AddrFrom16([16]byte(body[0:16])).Unmap(), binary.BigEndian.Uint16(body[32:34])), nil
	}
	// UNSPEC and non-TCP families carry no client address the relay can use: keep the peer.
	return peer, nil
}

// tcpAddr builds the client address the rest of the relay sees, unmapped.
func tcpAddr(ip netip.Addr, port uint16) net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), port))
}

// addrPortOfNet returns the address of a peer, unmapped.
func addrPortOfNet(a net.Addr) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// trustedBy reports whether ip lies in one of the trusted prefixes.
func trustedBy(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
