package relay

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-connect/internal/transportserver"
)

// WebSocket tunnel (PROTOCOL.md 8.1a). apps-wan Traefik ends the outer TLS for connect.hsulab.net and sends
// /v1/tunnel to this plain-HTTP listener. After the upgrade the client runs TLS 1.3 inside the WebSocket against the
// tunnel certificate (pinned CA) with its own client certificate; the session then joins the relay like any other
// transport. The listener answers nothing else. Its own pending bound keeps unfinished handshakes from filling it.
const (
	// tunnelHeadLimit bounds the upgrade request head.
	tunnelHeadLimit = 16 << 10
	// tunnelPendingLimit and tunnelPendingPerSource bound the upgraded connections still in their inner handshake.
	tunnelPendingLimit     = 256
	tunnelPendingPerSource = 8
)

// bindTunnel opens the tunnel listener when TunnelAddr is set.
func (r *Relay) bindTunnel(verify transportserver.PeerVerifier) error {
	if r.cfg.TunnelAddr == "" {
		return nil
	}
	certs, err := transportserver.NewCertReloader(r.cfg.TunnelCertFile, r.cfg.TunnelKeyFile)
	if err != nil {
		return fmt.Errorf("relay: load tunnel certificate: %w", err)
	}
	r.tunnelCerts = certs
	r.tunnelPending = newBrowserPending(tunnelPendingLimit, tunnelPendingPerSource)
	r.tunnelLn, err = listen(r.cfg.TunnelAddr)
	if err != nil {
		return fmt.Errorf("relay: listen tunnel: %w", err)
	}
	r.tunnel, err = transportserver.NewTunnelListener(r.tunnelLn.Addr(), transportserver.TunnelOptions{
		GetCertificate:   certs.GetCertificate,
		Verify:           verify,
		Admission:        r.adm,
		ClientIP:         func(req *http.Request) netip.Addr { return browserClientIP(req, r.cfg.ProxyTrusted) },
		Acquire:          r.tunnelPending.acquire,
		Event:            r.tunnelEvent,
		HandshakeTimeout: r.cfg.tunnelHandshakeTimeout,
	})
	if err != nil {
		return fmt.Errorf("relay: tunnel listener: %w", err)
	}
	r.tunnelSrv = &http.Server{Handler: r.tunnel.Handler(), ReadHeaderTimeout: routeHeadTimeout, MaxHeaderBytes: tunnelHeadLimit}
	return nil
}

// tunnelEvent counts a tunnel outcome. Failures also count in relay_handshake_failures_total as tunnel_<reason>.
func (r *Relay) tunnelEvent(result string) {
	r.metrics.tunnelHandshakes.Inc(result)
	if result != transportserver.TunnelOpened {
		r.metrics.handshakeFail.Inc("tunnel_" + result)
	}
}

// TunnelAddr is the address of the tunnel listener, or nil when it is disabled.
func (r *Relay) TunnelAddr() net.Addr {
	if r.tunnelLn == nil {
		return nil
	}
	return r.tunnelLn.Addr()
}

// presenceTransport is the transport recorded for a machine. The tunnel is a WebSocket to connect-api and the
// machines table, whose transport values (quic, tcp, ws) stay as they are.
func presenceTransport(k transport.Kind) string {
	if k == transport.KindWSTunnel {
		return string(transport.KindWS)
	}
	return string(k)
}

// count is the number of pending connections.
func (p *browserPending) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total
}
