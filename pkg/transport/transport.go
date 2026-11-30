// Package transport defines the interfaces and timing constants of the hsulab-connect/1
// transports (design doc sections 1, 4.4 and 7). It contains no implementation: QUIC, TCP+TLS
// with yamux, and WebSocket+yamux are built in S3, the relay in S4 and the daemon in S5.
//
// Model: one Session per daemon or CLI connection to the relay. Stream 0 is the control stream,
// opened by the client; the relay opens data streams toward the target (see proto/control.proto).
// Every transport exposes the same Session and Stream behavior, so the layers above do not
// know which one won the race.
package transport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"time"
)

// Kind names a transport.
type Kind string

// Transport kinds. The string values appear in Hello.transport and in the machines table.
const (
	KindQUIC Kind = "quic"
	KindTCP  Kind = "tcp"
	KindWS   Kind = "ws"
)

// ALPN is the application protocol on QUIC and on TLS over TCP.
const ALPN = "hsulab-connect/1"

// WebSocketPath is the WebSocket endpoint on relay.hsulab.net (wss, then yamux).
const WebSocketPath = "/v1/ws"

// Timing and limit constants. Values are design decisions (sections 1, 4.4, 7); changing one
// is a design change.
const (
	// RaceStagger is how long QUIC gets alone before TCP+TLS starts in parallel.
	RaceStagger = 300 * time.Millisecond
	// RaceBudget is the overall time allowed for the first transport to connect.
	RaceBudget = 3 * time.Second
	// ReprobeInterval is how often QUIC is retried after a fallback. Only new streams move back.
	ReprobeInterval = 5 * time.Minute

	// QUICKeepAlive and QUICIdleTimeout are the QUIC keepalive and idle settings.
	QUICKeepAlive   = 15 * time.Second
	QUICIdleTimeout = 60 * time.Second
	// QUICHandshakeTimeout bounds the QUIC handshake inside the race.
	QUICHandshakeTimeout = 5 * time.Second

	// YamuxKeepAlive is the keepalive interval for the TCP and WebSocket transports.
	YamuxKeepAlive = 15 * time.Second
	// YamuxMaxStreamWindow raises the 256 KiB default for WAN bulk transfers.
	YamuxMaxStreamWindow = 8 << 20

	// AppPingInterval is the application-level ping on the control stream.
	AppPingInterval = 30 * time.Second

	// ReconnectBackoffMin and ReconnectBackoffMax bound the jittered exponential backoff.
	ReconnectBackoffMin = 1 * time.Second
	ReconnectBackoffMax = 32 * time.Second
	// ReconnectResetAfter is how long a connection must stay up before the backoff resets.
	ReconnectResetAfter = 5 * time.Minute

	// UDPIdleTimeout closes a UDP flow that has been silent for this long (phase 3).
	UDPIdleTimeout = 60 * time.Second

	// MaxConcurrentStreamsPerMachine is a safety ceiling against runaway clients. There are no usage quotas.
	MaxConcurrentStreamsPerMachine = 4096
	// HandshakesPerSecondPerIP is the admission limit for new connections from one source IP.
	HandshakesPerSecondPerIP = 10
	// FailedMTLSPenalty is how long a source IP is blocked after a failed mTLS handshake.
	FailedMTLSPenalty = 60 * time.Second
)

// Session is one multiplexed connection between a client (daemon or CLI) and the relay.
type Session interface {
	// Kind reports which transport carries the session.
	Kind() Kind
	// OpenStream opens a new stream from this side. Stream 0 is opened by the client.
	OpenStream(ctx context.Context) (Stream, error)
	// AcceptStream waits for a stream opened by the peer (data streams from the relay).
	AcceptStream(ctx context.Context) (Stream, error)
	// PeerKeyID is the key ID (sha256 of the raw Ed25519 public key) of the peer that the
	// listener authenticated through mTLS. It is empty on the client side.
	PeerKeyID() string
	// RemoteAddr is the address of the peer as the listener saw it (server sessions). It is the
	// zero value on client sessions and when the transport does not expose an address.
	RemoteAddr() netip.AddrPort
	// Done is closed when the session ends for any reason.
	Done() <-chan struct{}
	// Close ends the session and all its streams.
	Close() error
}

// Stream is one bidirectional byte stream inside a Session.
type Stream interface {
	// Close releases the stream. On QUIC it closes the write side and stops reading; on yamux it
	// closes the write side and the read side ends when the peer closes (yamux has no read-side
	// close). Use CloseWrite to half-close without releasing the stream.
	io.ReadWriteCloser
	// CloseWrite half-closes the stream; the peer can still send until it closes.
	CloseWrite() error
	// SetDeadline sets the read and write deadline, as net.Conn does.
	SetDeadline(t time.Time) error
}

// Target is where a client connects: the relay's QUIC address, TCP address and WebSocket URL.
type Target struct {
	// Host is the TLS server name, normally relay.hsulab.net.
	Host string
	// QUICAddr is host:port for QUIC (UDP 443 or the LAN VIP).
	QUICAddr string
	// TCPAddr is host:port for TLS over TCP (443).
	TCPAddr string
	// WSURL is wss://relay.hsulab.net/v1/ws.
	WSURL string
	// LANCandidates come from Welcome in a previous session; they are tried first on LAN.
	LANCandidates []string
}

// DialOptions controls which transports a dial may use.
type DialOptions struct {
	// Force restricts the dial to one transport (--transport quic|tcp|ws). Empty means race.
	Force Kind
	// TLSConfig carries the client certificate (self-signed by the machine or device key, pinned
	// on the relay) and the ALPN list. Implementations must set NextProtos to ALPN.
	TLSConfig *tls.Config
}

// Dialer opens a Session to a Target. Dial races the transports (QUIC first, TCP after
// RaceStagger, WebSocket only when forced or when both fail) and returns the first to connect.
type Dialer interface {
	Dial(ctx context.Context, target Target, opts DialOptions) (Session, error)
}

// Listener accepts sessions on the relay.
type Listener interface {
	// Accept returns the next authenticated session. Admission limits apply before the handshake.
	Accept(ctx context.Context) (Session, error)
	// Addr is the local address the listener is bound to.
	Addr() net.Addr
	// Kind is the transport this listener serves.
	Kind() Kind
	Close() error
}

// PathMemory remembers which transport worked per network, so reconnects skip the race.
// The key is a network fingerprint (for example gateway MAC or public IP).
type PathMemory interface {
	// Preferred returns the remembered transport for network, if any.
	Preferred(network string) (Kind, bool)
	// Remember records the transport that connected for network.
	Remember(network string, kind Kind)
}
