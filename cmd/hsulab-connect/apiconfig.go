package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// apiConfig is the environment of `hsulab-connect api`. Every value is validated at startup; a bad
// value stops the process before it serves traffic.
type apiConfig struct {
	DatabaseURL        string
	MigrateEnabled     bool
	MigrationsDir      string
	DBMaxConns         int32
	ListenAddr         string
	InternalListenAddr string
	MetricsAddr        string
	InternalTLSCert    string
	InternalTLSKey     string
	InternalClientCA   string
	EdgeClientCA       string
	Audience           string
	Issuer             string
	PortalOrigin       string
	// ChainResetNotify sends connect.chain_reset (CONNECT_CHAIN_RESET_NOTIFY). Default false: Portal must allow the
	// topic first, or every reset would produce a rejected notification.
	ChainResetNotify bool
	// AuthorityNotify sends the change-of-authority topics (CONNECT_AUTHORITY_NOTIFY). Default false until Portal allows them.
	AuthorityNotify bool
	// PortalBridgeURL is the base URL of the Portal bridge calls (P1 to P5). It defaults to PortalOrigin.
	// Set it to the in-cluster Portal service in production (HSULAB_PORTAL_BRIDGE_URL). JWT issuer and JWKS
	// validation stay on PortalOrigin.
	PortalBridgeURL string
	CORSOrigin      string
	PublicAPIBase   string
	// LatestDaemonVersion is the newest hsulabd release shown as latestVersion (CONNECT_LATEST_DAEMON_VERSION).
	LatestDaemonVersion string
	WebAuthnRPID        string
	WebAuthnOrigins     []string
	ActionTokenKey      []byte
	SSHCASealKey        []byte
	SSHCACreate         bool
	BridgeToken         string
	LogLevel            string
	// TrustedProxyCIDRs lists the peers whose X-Forwarded-For is trusted (Traefik). Empty means none.
	TrustedProxyCIDRs []netip.Prefix
	// RelayInternalURL is the relay's internal origin for metrics; empty disables the dashboard metrics.
	RelayInternalURL string
	// RelayClientCert, RelayClientKey and RelayCA configure mTLS to the relay's internal API.
	RelayClientCert string
	RelayClientKey  string
	RelayCA         string
}

const (
	defaultListen     = ":8080"
	defaultInternal   = ":8081"
	defaultMetrics    = "127.0.0.1:9101"
	defaultAudience   = "https://connect.hsulab.net"
	defaultPortal     = "https://portal.hsulab.net"
	defaultPublicBase = "https://connect.hsulab.net/api/v1"
	defaultRPID       = "portal.hsulab.net"
	defaultMigrations = "db/migrations"
	minActionTokenKey = 32
)

// loadAPIConfig reads and validates the API configuration from getenv.
func loadAPIConfig(getenv func(string) string) (apiConfig, error) {
	var errs []error
	get := func(name, def string) string {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
		return def
	}
	cfg := apiConfig{
		DatabaseURL:         getenv("CONNECT_DATABASE_URL"),
		MigrationsDir:       get("CONNECT_MIGRATIONS_DIR", defaultMigrations),
		ListenAddr:          get("CONNECT_LISTEN_ADDR", defaultListen),
		InternalListenAddr:  get("CONNECT_INTERNAL_LISTEN_ADDR", defaultInternal),
		MetricsAddr:         get("CONNECT_METRICS_ADDR", defaultMetrics),
		InternalTLSCert:     getenv("CONNECT_INTERNAL_TLS_CERT"),
		InternalTLSKey:      getenv("CONNECT_INTERNAL_TLS_KEY"),
		EdgeClientCA:        getenv("CONNECT_EDGE_CLIENT_CA"),
		InternalClientCA:    getenv("CONNECT_INTERNAL_CLIENT_CA"),
		Audience:            get("CONNECT_AUDIENCE", defaultAudience),
		Issuer:              get("CONNECT_TOKEN_ISSUER", defaultPortal),
		PortalOrigin:        get("CONNECT_PORTAL_ORIGIN", defaultPortal),
		PublicAPIBase:       get("CONNECT_PUBLIC_API_BASE", defaultPublicBase),
		LatestDaemonVersion: get("CONNECT_LATEST_DAEMON_VERSION", ""),
		WebAuthnRPID:        get("CONNECT_WEBAUTHN_RP_ID", defaultRPID),
		BridgeToken:         getenv("HSULAB_PORTAL_BRIDGE_TOKEN"),
		LogLevel:            get("CONNECT_LOG_LEVEL", "info"),
	}
	cfg.CORSOrigin = get("CONNECT_CORS_ORIGIN", cfg.PortalOrigin)
	cfg.PortalBridgeURL = strings.TrimRight(get("HSULAB_PORTAL_BRIDGE_URL", cfg.PortalOrigin), "/")
	if err := validBridgeURL(cfg.PortalBridgeURL); err != nil {
		errs = append(errs, err)
	}
	cfg.RelayInternalURL = getenv("CONNECT_RELAY_INTERNAL_URL")
	cfg.RelayClientCert = getenv("CONNECT_RELAY_CLIENT_CERT")
	cfg.RelayClientKey = getenv("CONNECT_RELAY_CLIENT_KEY")
	cfg.RelayCA = getenv("CONNECT_RELAY_CA")
	if proxies, perr := trustedProxies(getenv("CONNECT_TRUSTED_PROXY_CIDRS")); perr != nil {
		errs = append(errs, perr)
	} else {
		cfg.TrustedProxyCIDRs = proxies
	}
	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("CONNECT_DATABASE_URL is required"))
	}
	var err error
	// Off by default: production runs `hsulab-connect migrate` as its own step, before the API is updated.
	if cfg.MigrateEnabled, err = boolEnv(getenv, "CONNECT_MIGRATE"); err != nil {
		errs = append(errs, err)
	}
	if cfg.ChainResetNotify, err = boolEnv(getenv, "CONNECT_CHAIN_RESET_NOTIFY"); err != nil {
		errs = append(errs, err)
	}
	if cfg.AuthorityNotify, err = boolEnv(getenv, "CONNECT_AUTHORITY_NOTIFY"); err != nil {
		errs = append(errs, err)
	}
	if cfg.SSHCACreate, err = boolEnv(getenv, "CONNECT_SSH_CA_CREATE"); err != nil {
		errs = append(errs, err)
	}
	cfg.DBMaxConns = 10
	if v := getenv("CONNECT_DB_MAX_CONNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 18 {
			errs = append(errs, errors.New("CONNECT_DB_MAX_CONNS must be 1..18 (the role allows 20 connections)"))
		} else {
			cfg.DBMaxConns = int32(n) //nolint:gosec // values bounded by validation or by the database type
		}
	}
	for _, name := range []string{"CONNECT_AUDIENCE", "CONNECT_PUBLIC_API_BASE", "CONNECT_PORTAL_ORIGIN", "CONNECT_CORS_ORIGIN", "CONNECT_TOKEN_ISSUER"} {
		if v := getenv(name); v != "" {
			if e := validHTTPS(v, name); e != nil {
				errs = append(errs, e)
			}
		}
	}
	if cfg.CORSOrigin != defaultPortal {
		// The allowlist is exactly the Portal origin (PROTOCOL.md section 5, CORS).
		errs = append(errs, errors.New("CONNECT_CORS_ORIGIN must be https://portal.hsulab.net"))
	}
	if u, err := url.Parse(cfg.CORSOrigin); err == nil && (u.Path != "" || u.RawQuery != "") {
		errs = append(errs, errors.New("CONNECT_CORS_ORIGIN must be an origin without a path"))
	}
	key, err := decodeSecret(getenv("CONNECT_ACTION_TOKEN_KEY"))
	if err != nil || len(key) < minActionTokenKey {
		errs = append(errs, fmt.Errorf("CONNECT_ACTION_TOKEN_KEY must be base64 of at least %d bytes", minActionTokenKey))
	}
	cfg.ActionTokenKey = key
	if v := getenv("CONNECT_SSH_CA_SEAL_KEY"); v != "" {
		seal, err := decodeSecret(v)
		if err != nil || len(seal) != 32 {
			errs = append(errs, errors.New("CONNECT_SSH_CA_SEAL_KEY must be base64 of exactly 32 bytes"))
		}
		cfg.SSHCASealKey = seal
	}
	if cfg.SSHCACreate && len(cfg.SSHCASealKey) == 0 {
		errs = append(errs, errors.New("CONNECT_SSH_CA_CREATE needs CONNECT_SSH_CA_SEAL_KEY"))
	}
	origins := get("CONNECT_WEBAUTHN_ORIGINS", defaultPortal)
	for _, o := range strings.Split(origins, ",") {
		o = strings.TrimSpace(o)
		if e := validHTTPS(o, "CONNECT_WEBAUTHN_ORIGINS"); e != nil {
			errs = append(errs, e)
		}
		cfg.WebAuthnOrigins = append(cfg.WebAuthnOrigins, o)
	}
	if (cfg.InternalTLSCert == "") != (cfg.InternalTLSKey == "") {
		errs = append(errs, errors.New("CONNECT_INTERNAL_TLS_CERT and CONNECT_INTERNAL_TLS_KEY must be set together"))
	}
	if cfg.InternalTLSCert == "" && getenv("CONNECT_INTERNAL_INSECURE_HTTP") != "true" {
		errs = append(errs, errors.New("the internal listener needs TLS (CONNECT_INTERNAL_TLS_CERT/KEY, client CA); CONNECT_INTERNAL_INSECURE_HTTP=true is for local development only"))
	}
	if cfg.EdgeClientCA != "" && cfg.InternalTLSCert == "" {
		errs = append(errs, errors.New("CONNECT_EDGE_CLIENT_CA requires internal mTLS"))
	}
	if cfg.InternalTLSCert != "" && cfg.InternalClientCA == "" {
		errs = append(errs, errors.New("CONNECT_INTERNAL_CLIENT_CA is required with the internal TLS certificate"))
	}
	if len(errs) > 0 {
		return apiConfig{}, errors.Join(errs...)
	}
	return cfg, nil
}

func boolEnv(getenv func(string) string, name string) (bool, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	return b, nil
}

// validBridgeURL accepts an https origin. Plain http is allowed only for in-cluster service names (.svc and
// .svc.cluster.local), where the bridge token never leaves the cluster network. A query or fragment is refused.
func validBridgeURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("HSULAB_PORTAL_BRIDGE_URL must be a base URL without query or fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")) {
		return nil
	}
	return errors.New("HSULAB_PORTAL_BRIDGE_URL must be https (http only for in-cluster .svc names)")
}

func validHTTPS(raw, name string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s must be an https URL", name)
	}
	return nil
}

// decodeSecret accepts standard or URL-safe base64.
func decodeSecret(v string) ([]byte, error) {
	if v == "" {
		return nil, errors.New("empty")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// trustedProxies parses CONNECT_TRUSTED_PROXY_CIDRS, a comma-separated list of CIDRs. Only the
// immediate peer is matched against it, and X-Forwarded-For is read only from those peers.
func trustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("CONNECT_TRUSTED_PROXY_CIDRS: %q is not a CIDR", part)
		}
		out = append(out, p)
	}
	return out, nil
}
