package transport

import (
	"crypto/tls"
	"errors"
	"io"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// Errors shared by the dial and listen paths.
var (
	ErrClosed          = errors.New("transport: closed")
	ErrALPN            = errors.New("transport: peer did not negotiate " + ALPN)
	ErrInsecureConfig  = errors.New("transport: TLSConfig must not set InsecureSkipVerify")
	ErrNoAddress       = errors.New("transport: target has no address for this transport")
	ErrUnknownKind     = errors.New("transport: unknown transport kind")
	errNeedVerifier    = errors.New("transport: listener needs a verifier and an admission guard")
	errNeedCertificate = errors.New("transport: listener needs a certificate source")
)

// Flow-control windows. Stream windows match the yamux window; the connection window allows a
// few streams at full speed on a WAN link.
const (
	quicInitialStreamWindow     = 1 << 20
	quicMaxStreamWindow         = YamuxMaxStreamWindow
	quicInitialConnectionWindow = 4 << 20
	quicMaxConnectionWindow     = 32 << 20
	yamuxAcceptBacklog          = 1024
	yamuxStreamOpenTimeout      = 10 * time.Second
	handshakeTimeout            = 5 * time.Second
)

// quicConfig returns the QUIC settings from docs/PROTOCOL.md section 8.1. A fresh value is
// returned on each call so that callers cannot change a shared configuration.
func quicConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:                QUICKeepAlive,
		MaxIdleTimeout:                 QUICIdleTimeout,
		HandshakeIdleTimeout:           QUICHandshakeTimeout,
		MaxIncomingStreams:             MaxConcurrentStreamsPerMachine,
		InitialStreamReceiveWindow:     quicInitialStreamWindow,
		MaxStreamReceiveWindow:         quicMaxStreamWindow,
		InitialConnectionReceiveWindow: quicInitialConnectionWindow,
		MaxConnectionReceiveWindow:     quicMaxConnectionWindow,
	}
}

// yamuxConfig returns the yamux settings for the TCP and WebSocket transports (section 8.1).
// Logging goes nowhere: transport errors surface through the session's Done and the dial errors.
func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = YamuxKeepAlive
	cfg.MaxStreamWindowSize = YamuxMaxStreamWindow
	cfg.AcceptBacklog = yamuxAcceptBacklog
	cfg.StreamOpenTimeout = yamuxStreamOpenTimeout
	cfg.LogOutput = io.Discard
	return cfg
}

// serverTLSConfig is the relay's TLS configuration for hsulab-connect/1 over QUIC and TCP. The
// server certificate is obtained per handshake through getCert, so that a reloaded certificate
// is used by new connections without a restart. The client certificate is required, but it is
// checked after the handshake by the caller's PeerVerifier (see peerKeyID), so that failures can
// be attributed to the source address.
func serverTLSConfig(getCert CertFunc) *tls.Config {
	return &tls.Config{
		GetCertificate: getCert,
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{ALPN},
		ClientAuth:     tls.RequireAnyClientCert,
	}
}

// wsServerTLSConfig is the TLS configuration for an HTTPS server that carries the WebSocket path.
// WebSocket upgrades need HTTP/1.1, so ALPN is http/1.1 here, not hsulab-connect/1.
func wsServerTLSConfig(cert tls.Certificate) *tls.Config {
	cfg := serverTLSConfig(StaticCertificate(cert))
	cfg.NextProtos = []string{wsALPN}
	return cfg
}

// clientTLSConfig derives the per-dial TLS configuration from base (the caller's client
// certificate and roots). base is never modified.
func clientTLSConfig(base *tls.Config, target Target) (*tls.Config, error) {
	if target.Host == "" {
		return nil, errors.New("transport: target has no host name")
	}
	var cfg *tls.Config
	if base != nil {
		if base.InsecureSkipVerify {
			return nil, ErrInsecureConfig
		}
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.ServerName = target.Host
	cfg.NextProtos = []string{ALPN}
	return cfg, nil
}

// checkALPN rejects a TLS peer that did not negotiate the hsulab-connect/1 protocol.
func checkALPN(state tls.ConnectionState) error {
	if state.NegotiatedProtocol != ALPN {
		return ErrALPN
	}
	return nil
}
