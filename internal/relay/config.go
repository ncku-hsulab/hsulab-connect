package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// EnvPrefix prefixes every relay environment variable.
const EnvPrefix = "HSULAB_RELAY_"

// Config is the relay configuration. LoadConfig reads it from the environment; tests build it
// directly. Validate must pass before New is called.
type Config struct {
	// QUICAddr is the UDP listen address for hsulab-connect/1 over QUIC (UDP 443 or the VIP).
	QUICAddr string
	// TLSAddr is the TCP listen address. It serves hsulab-connect/1 (yamux) and the WebSocket
	// path /v1/ws, split by ALPN on the same port.
	TLSAddr string
	// TraefikAddr opts into the legacy HTTP_ROUTE listener. Connect 2 uses hsulab-edge.
	TraefikAddr string
	// InternalAddr serves the metrics query and live endpoints to connect-api (mTLS).
	InternalAddr string
	// MetricsAddr serves Prometheus text metrics on an internal port.
	MetricsAddr string
	// BrowserAddr is the plain-HTTP listener of the browser endpoint /v1/browser (PROTOCOL.md 12.8).
	// apps-wan Traefik terminates TLS in front of it. Empty disables the endpoint.
	BrowserAddr string
	// BrowserOrigins are the exact Origin values the browser endpoint accepts (production:
	// https://portal.hsulab.net). Required when BrowserAddr is set.
	BrowserOrigins []string
	// BrowserPendingLimit bounds the browser connections that have not completed their hello, in total;
	// BrowserPendingPerSource bounds them per source (IPv6 by /64, IPv4 by address). Connections over a bound
	// are refused with HTTP 429 before the upgrade (PROTOCOL.md 12.8).
	BrowserPendingLimit     int
	BrowserPendingPerSource int

	// TunnelAddr is the plain-HTTP listener of the WebSocket tunnel /v1/tunnel (PROTOCOL.md 8.1a). apps-wan Traefik
	// ends the outer TLS for connect.hsulab.net in front of it; the relay's own TLS runs inside the WebSocket. Empty
	// disables the tunnel.
	TunnelAddr string
	// TunnelCertFile and TunnelKeyFile are the relay's inner certificate, signed by the tunnel CA that clients pin.
	// Required when TunnelAddr is set; reloaded like the public certificate.
	TunnelCertFile string
	TunnelKeyFile  string

	// CertFile and KeyFile are the public relay certificate (cert-manager). Read at start.
	CertFile string
	KeyFile  string

	// InternalCertFile and InternalKeyFile are the server certificate of the internal API.
	InternalCertFile string
	InternalKeyFile  string
	// InternalClientCAFile verifies the client certificate of connect-api.
	InternalClientCAFile string

	// FeedURL is the base URL of connect-api's internal API (feed, presence, audit, reports).
	FeedURL string
	// FeedCAFile, FeedCertFile and FeedKeyFile are the relay's client identity toward connect-api.
	FeedCAFile   string
	FeedCertFile string
	FeedKeyFile  string

	// LANCandidates are "host:port" endpoints sent in Welcome for daemons inside a lab network.
	LANCandidates []string

	// MaxStreamsPerMachine is the concurrent data stream ceiling per target machine (at most 4096).
	MaxStreamsPerMachine int
	// MaxStreamsPerUserPerMachine, MaxStreamsPerDevicePerMachine and MaxPublicStreamsPerMachine are protective budgets
	// on one target: one requester user, one requester device, and the anonymous public-route requests (Traefik). Each
	// is a separate budget, so one user or the public traffic cannot take the whole machine (PROTOCOL.md 8.8, F).
	MaxStreamsPerUserPerMachine   int
	MaxStreamsPerDevicePerMachine int
	MaxPublicStreamsPerMachine    int
	// ProofTimeout bounds the relay's wait for connect-api's directory proof (PROTOCOL.md 12.1a).
	ProofTimeout time.Duration
	// ShutdownGrace bounds how long streams may finish after a shutdown starts.
	ShutdownGrace time.Duration
	// InsecureInternal disables mTLS on the internal API and the feed client. It is for tests and
	// local development only and requires every internal address to be loopback.
	InsecureInternal bool

	// ProxyTrusted lists the peers whose PROXY protocol header (v1 or v2) is read on the public TCP port
	// (HSULAB_RELAY_PROXY_TRUSTED_CIDRS), and whose X-Forwarded-For is read on the browser endpoint. Empty
	// disables the feature: every PROXY header is refused and X-Forwarded-For is ignored.
	ProxyTrusted []netip.Prefix

	// LogLevel is debug, info, warn or error.
	LogLevel string

	// admissionClock replaces the clock of the handshake guard. Tests use it so that loopback
	// clients are not throttled; production leaves it nil.
	admissionClock func() time.Time
	// tunnelHandshakeTimeout replaces the tunnel's inner handshake bound in tests; zero is the protocol value.
	tunnelHandshakeTimeout time.Duration
}

// DefaultConfig returns the production defaults for the ports and limits. Certificates and the
// feed URL have no defaults and must be set.
func DefaultConfig() Config {
	return Config{
		QUICAddr:             ":443",
		TLSAddr:              ":443",
		InternalAddr:         ":8443",
		MetricsAddr:          ":9100",
		MaxStreamsPerMachine: transport.MaxConcurrentStreamsPerMachine,
		// Protective limits, not quotas: a single user or device cannot hold more than these streams on one machine.
		MaxStreamsPerUserPerMachine:   256,
		MaxStreamsPerDevicePerMachine: 64,
		MaxPublicStreamsPerMachine:    256,
		BrowserPendingLimit:           256,
		BrowserPendingPerSource:       8,
		ProofTimeout:                  2 * time.Second,
		ShutdownGrace:                 10 * time.Second,
		LogLevel:                      "info",
	}
}

// LoadConfig reads the relay configuration from getenv, starting from DefaultConfig.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := DefaultConfig()
	get := func(name string) string { return strings.TrimSpace(getenv(EnvPrefix + name)) }
	strFields := map[string]*string{
		"QUIC_ADDR":               &cfg.QUICAddr,
		"TLS_ADDR":                &cfg.TLSAddr,
		"TRAEFIK_ADDR":            &cfg.TraefikAddr,
		"INTERNAL_ADDR":           &cfg.InternalAddr,
		"METRICS_ADDR":            &cfg.MetricsAddr,
		"BROWSER_ADDR":            &cfg.BrowserAddr,
		"TUNNEL_ADDR":             &cfg.TunnelAddr,
		"TUNNEL_CERT_FILE":        &cfg.TunnelCertFile,
		"TUNNEL_KEY_FILE":         &cfg.TunnelKeyFile,
		"CERT_FILE":               &cfg.CertFile,
		"KEY_FILE":                &cfg.KeyFile,
		"INTERNAL_CERT_FILE":      &cfg.InternalCertFile,
		"INTERNAL_KEY_FILE":       &cfg.InternalKeyFile,
		"INTERNAL_CLIENT_CA_FILE": &cfg.InternalClientCAFile,
		"FEED_URL":                &cfg.FeedURL,
		"FEED_CA_FILE":            &cfg.FeedCAFile,
		"FEED_CERT_FILE":          &cfg.FeedCertFile,
		"FEED_KEY_FILE":           &cfg.FeedKeyFile,
		"LOG_LEVEL":               &cfg.LogLevel,
	}
	for name, dst := range strFields {
		if v := get(name); v != "" {
			*dst = v
		}
	}
	if v := get("LAN_CANDIDATES"); v != "" {
		cfg.LANCandidates = splitList(v)
	}
	if v := get("BROWSER_ORIGINS"); v != "" {
		cfg.BrowserOrigins = splitList(v)
	}
	if v := get("MAX_STREAMS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("%sMAX_STREAMS: %w", EnvPrefix, err)
		}
		cfg.MaxStreamsPerMachine = n
	}
	for name, dst := range map[string]*int{
		"MAX_STREAMS_PER_USER":       &cfg.MaxStreamsPerUserPerMachine,
		"MAX_STREAMS_PER_DEVICE":     &cfg.MaxStreamsPerDevicePerMachine,
		"MAX_PUBLIC_STREAMS":         &cfg.MaxPublicStreamsPerMachine,
		"BROWSER_PENDING":            &cfg.BrowserPendingLimit,
		"BROWSER_PENDING_PER_SOURCE": &cfg.BrowserPendingPerSource,
	} {
		if v := get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return Config{}, fmt.Errorf("%s%s: %w", EnvPrefix, name, err)
			}
			*dst = n
		}
	}
	if v := get("PROOF_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("%sPROOF_TIMEOUT: %w", EnvPrefix, err)
		}
		cfg.ProofTimeout = d
	}
	if v := get("SHUTDOWN_GRACE"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("%sSHUTDOWN_GRACE: %w", EnvPrefix, err)
		}
		cfg.ShutdownGrace = d
	}
	if v := get("INSECURE_INTERNAL"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("%sINSECURE_INTERNAL: %w", EnvPrefix, err)
		}
		cfg.InsecureInternal = b
	}
	if v := get("PROXY_TRUSTED_CIDRS"); v != "" {
		prefixes, err := parseTrustedCIDRs(v)
		if err != nil {
			return Config{}, fmt.Errorf("%sPROXY_TRUSTED_CIDRS: %w", EnvPrefix, err)
		}
		cfg.ProxyTrusted = prefixes
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parseTrustedCIDRs reads a comma-separated list of CIDRs or single addresses. A prefix of /0 is refused:
// it would trust every peer to name its own client address.
func parseTrustedCIDRs(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			a, aerr := netip.ParseAddr(part)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not a CIDR or address", part)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%q is too broad; list the load balancer's addresses", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Validate checks the configuration. Errors name the setting and never include secrets.
func (c Config) Validate() error {
	for name, addr := range map[string]string{
		"QUIC_ADDR": c.QUICAddr, "TLS_ADDR": c.TLSAddr,
		"INTERNAL_ADDR": c.InternalAddr, "METRICS_ADDR": c.MetricsAddr,
	} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("%s%s: must be host:port: %w", EnvPrefix, name, err)
		}
	}
	if c.TraefikAddr != "" {
		if _, _, err := net.SplitHostPort(c.TraefikAddr); err != nil {
			return fmt.Errorf("%sTRAEFIK_ADDR: must be host:port: %w", EnvPrefix, err)
		}
	}
	if err := c.validateBrowser(); err != nil {
		return err
	}
	if c.TunnelAddr != "" {
		if _, _, err := net.SplitHostPort(c.TunnelAddr); err != nil {
			return fmt.Errorf("%sTUNNEL_ADDR: must be host:port: %w", EnvPrefix, err)
		}
		if c.TunnelCertFile == "" || c.TunnelKeyFile == "" {
			return fmt.Errorf("%sTUNNEL_CERT_FILE and %sTUNNEL_KEY_FILE are required with %sTUNNEL_ADDR", EnvPrefix, EnvPrefix, EnvPrefix)
		}
	}
	for _, lan := range c.LANCandidates {
		if _, port, err := net.SplitHostPort(lan); err != nil || port == "" {
			return fmt.Errorf("%sLAN_CANDIDATES: %q must be host:port", EnvPrefix, lan)
		}
	}
	if c.MaxStreamsPerMachine < 1 || c.MaxStreamsPerMachine > transport.MaxConcurrentStreamsPerMachine {
		return fmt.Errorf("%sMAX_STREAMS: must be between 1 and %d", EnvPrefix, transport.MaxConcurrentStreamsPerMachine)
	}
	for name, n := range map[string]int{
		"MAX_STREAMS_PER_USER":   c.MaxStreamsPerUserPerMachine,
		"MAX_STREAMS_PER_DEVICE": c.MaxStreamsPerDevicePerMachine,
		"MAX_PUBLIC_STREAMS":     c.MaxPublicStreamsPerMachine,
	} {
		if n < 1 || n > transport.MaxConcurrentStreamsPerMachine {
			return fmt.Errorf("%s%s: must be between 1 and %d", EnvPrefix, name, transport.MaxConcurrentStreamsPerMachine)
		}
	}
	if c.ProofTimeout <= 0 || c.ProofTimeout > 30*time.Second {
		return fmt.Errorf("%sPROOF_TIMEOUT: must be in (0, 30s]", EnvPrefix)
	}
	if c.ShutdownGrace <= 0 || c.ShutdownGrace > time.Minute {
		return fmt.Errorf("%sSHUTDOWN_GRACE: must be in (0, 1m]", EnvPrefix)
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New(EnvPrefix + "CERT_FILE and " + EnvPrefix + "KEY_FILE are required")
	}
	if c.FeedURL == "" {
		return errors.New(EnvPrefix + "FEED_URL is required")
	}
	if c.InsecureInternal {
		addrs := []string{c.InternalAddr, c.MetricsAddr}
		if c.TraefikAddr != "" {
			addrs = append(addrs, c.TraefikAddr)
		}
		for _, addr := range addrs {
			if !loopbackAddr(addr) {
				return fmt.Errorf("%sINSECURE_INTERNAL needs loopback listeners, got %q", EnvPrefix, addr)
			}
		}
		return nil
	}
	if c.InternalCertFile == "" || c.InternalKeyFile == "" || c.InternalClientCAFile == "" {
		return fmt.Errorf("%sINTERNAL_CERT_FILE, %sINTERNAL_KEY_FILE and %sINTERNAL_CLIENT_CA_FILE are required", EnvPrefix, EnvPrefix, EnvPrefix)
	}
	if c.FeedCAFile == "" || c.FeedCertFile == "" || c.FeedKeyFile == "" {
		return fmt.Errorf("%sFEED_CA_FILE, %sFEED_CERT_FILE and %sFEED_KEY_FILE are required", EnvPrefix, EnvPrefix, EnvPrefix)
	}
	if !strings.HasPrefix(c.FeedURL, "https://") {
		return fmt.Errorf("%sFEED_URL must use https", EnvPrefix)
	}
	return nil
}

// validateBrowser checks the browser endpoint settings. An origin is a scheme and host only, as browsers
// send it: compared byte for byte with the Origin header.
func (c Config) validateBrowser() error {
	if c.BrowserAddr == "" {
		if len(c.BrowserOrigins) > 0 {
			return fmt.Errorf("%sBROWSER_ORIGINS is set but %sBROWSER_ADDR is empty", EnvPrefix, EnvPrefix)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(c.BrowserAddr); err != nil {
		return fmt.Errorf("%sBROWSER_ADDR: must be host:port: %w", EnvPrefix, err)
	}
	if len(c.BrowserOrigins) == 0 {
		return fmt.Errorf("%sBROWSER_ORIGINS is required with %sBROWSER_ADDR", EnvPrefix, EnvPrefix)
	}
	if c.BrowserPendingLimit > 0 && c.BrowserPendingPerSource > c.BrowserPendingLimit {
		return fmt.Errorf("%sBROWSER_PENDING_PER_SOURCE must not exceed %sBROWSER_PENDING", EnvPrefix, EnvPrefix)
	}
	for _, o := range c.BrowserOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.String() != u.Scheme+"://"+u.Host {
			return fmt.Errorf("%sBROWSER_ORIGINS: %q must be scheme://host[:port]", EnvPrefix, o)
		}
	}
	return nil
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loopbackAddr reports whether a listen address binds only to the loopback interface.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
