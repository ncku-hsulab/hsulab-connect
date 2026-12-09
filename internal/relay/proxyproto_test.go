package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// proxyPair dials a loopback listener, sends payload from the client side and returns the server side of
// the connection after resolveProxy. The client writes first, so the server sees exactly what is sent.
func proxyPair(t *testing.T, payload []byte, trusted []netip.Prefix) (net.Conn, error) {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := new(net.Dialer).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			return
		}
		_, _ = c.Write(payload)
		t.Cleanup(func() { _ = c.Close() })
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	return resolveProxy(conn, trusted)
}

var loopbackTrusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

// TestProxyV1FromTrustedPeerNamesTheClient: a v1 header from a trusted peer sets the client address, and the
// bytes after it are served unchanged.
func TestProxyV1FromTrustedPeerNamesTheClient(t *testing.T) {
	payload := append([]byte("PROXY TCP4 203.0.113.7 192.0.2.1 51234 443\r\n"), []byte("hello-after-header")...)
	conn, err := proxyPair(t, payload, loopbackTrusted)
	if err != nil {
		t.Fatalf("resolveProxy: %v", err)
	}
	if got := conn.RemoteAddr().String(); got != "203.0.113.7:51234" {
		t.Fatalf("RemoteAddr = %s, want the header's source", got)
	}
	buf := make([]byte, len("hello-after-header"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello-after-header" {
		t.Fatalf("payload after header: %q %v", buf, err)
	}
}

// TestProxyV2FromTrustedPeerNamesTheClient: the binary form, IPv4 TCP.
func TestProxyV2FromTrustedPeerNamesTheClient(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(proxyV2Signature)
	buf.Write([]byte{0x21, 0x11, 0, 12})                    // PROXY, TCP over IPv4, 12 bytes
	buf.Write([]byte{198, 51, 100, 9, 192, 0, 2, 1})        // src, dst
	_ = binary.Write(&buf, binary.BigEndian, uint16(40404)) // src port
	_ = binary.Write(&buf, binary.BigEndian, uint16(443))   // dst port
	buf.WriteString("tls-bytes")
	conn, err := proxyPair(t, buf.Bytes(), loopbackTrusted)
	if err != nil {
		t.Fatalf("resolveProxy: %v", err)
	}
	if got := conn.RemoteAddr().String(); got != "198.51.100.9:40404" {
		t.Fatalf("RemoteAddr = %s", got)
	}
	out := make([]byte, len("tls-bytes"))
	if _, err := io.ReadFull(conn, out); err != nil || string(out) != "tls-bytes" {
		t.Fatalf("payload after v2 header: %q %v", out, err)
	}
}

// TestProxyFromUntrustedPeerIsRefused: a peer outside the trusted CIDRs cannot choose its address, and with
// no trusted CIDRs at all the feature is off.
func TestProxyFromUntrustedPeerIsRefused(t *testing.T) {
	payload := []byte("PROXY TCP4 203.0.113.7 192.0.2.1 51234 443\r\n\x16\x03\x01\x00\x00")
	if _, err := proxyPair(t, payload, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}); !errors.Is(err, errProxyUntrusted) {
		t.Fatalf("untrusted peer: err = %v, want errProxyUntrusted", err)
	}
	if _, err := proxyPair(t, payload, nil); !errors.Is(err, errProxyUntrusted) {
		t.Fatalf("feature disabled: err = %v, want errProxyUntrusted", err)
	}
}

// TestTrustedPeerWithoutHeaderIsRefused: a trusted proxy must name the client (audit F7). Otherwise every client
// behind it would share its address, admission bucket and penalty.
func TestTrustedPeerWithoutHeaderIsRefused(t *testing.T) {
	hello := []byte("\x16\x03\x01\x00\x20 client hello bytes")
	if _, err := proxyPair(t, hello, loopbackTrusted); !errors.Is(err, errProxyRequired) {
		t.Fatalf("trusted peer without a header: err = %v, want errProxyRequired", err)
	}
}

// TestUntrustedPeerWithoutHeaderKeepsItsAddress: a direct client sends no header, so the peer address stays and the
// bytes are untouched.
func TestUntrustedPeerWithoutHeaderKeepsItsAddress(t *testing.T) {
	hello := []byte("\x16\x03\x01\x00\x20 client hello bytes")
	conn, err := proxyPair(t, hello, nil)
	if err != nil {
		t.Fatalf("resolveProxy: %v", err)
	}
	if got := conn.RemoteAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.1" {
		t.Fatalf("RemoteAddr = %s, want the peer", got)
	}
	out := make([]byte, len(hello))
	if _, err := io.ReadFull(conn, out); err != nil || !bytes.Equal(out, hello) {
		t.Fatalf("bytes changed: %q %v", out, err)
	}
}

// TestMalformedProxyHeaderIsRefused: a header that does not follow the specification is refused, not guessed at.
func TestMalformedProxyHeaderIsRefused(t *testing.T) {
	for name, payload := range map[string][]byte{
		"v1 bad family":  []byte("PROXY TCP4 not-an-ip 192.0.2.1 1 443\r\n"),
		"v1 no CRLF":     []byte("PROXY TCP4 203.0.113.7 192.0.2.1 1 443\n"),
		"v1 family skew": []byte("PROXY TCP6 203.0.113.7 192.0.2.1 1 443\r\n"),
		"v2 bad version": append(append(append([]byte{}, proxyV2Signature...), 0x11, 0x11, 0, 12), make([]byte, 12)...),
	} {
		if _, err := proxyPair(t, payload, loopbackTrusted); !errors.Is(err, errProxyMalformed) {
			t.Fatalf("%s: err = %v, want errProxyMalformed", name, err)
		}
	}
}

// TestParseTrustedCIDRs: lists, single addresses, and the refusal of /0.
func TestParseTrustedCIDRs(t *testing.T) {
	got, err := parseTrustedCIDRs("10.70.50.0/24, 192.0.2.7")
	if err != nil || len(got) != 2 || got[1].String() != "192.0.2.7/32" {
		t.Fatalf("parse = %v %v", got, err)
	}
	if _, err := parseTrustedCIDRs("0.0.0.0/0"); err == nil {
		t.Fatal("/0 must be refused")
	}
	if _, err := parseTrustedCIDRs("not-a-cidr"); err == nil {
		t.Fatal("garbage must be refused")
	}
}
