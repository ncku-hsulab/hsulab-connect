//go:build connect2

package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/pkg/connectedge"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

type edgeService struct {
	*Relay
	kind, addr, portal string
	verifier           policy.Verifier
	target             transport.Target
	key                ed25519.PrivateKey
	trust              connectedge.Trust
	routes             edgeRoutes
}

// ServeEdge starts one private HTTP listener. The operator supplies the
// address behind Traefik. There is no public relay listener or OS tunnel.
func ServeEdge(ctx context.Context, getenv func(string) string, log *slog.Logger) error {
	get := func(name string) string { return getenv("CONNECT_EDGE_" + name) }
	kind, addr, portal, host := get("KIND"), get("LISTEN"), get("PORTAL_ORIGIN"), get("RELAY_HOST")
	cfg := DefaultConfig()
	cfg.FeedURL, cfg.FeedCAFile, cfg.FeedCertFile, cfg.FeedKeyFile = get("API_ORIGIN"), get("API_CA"), get("CERT"), get("KEY")
	for _, raw := range []string{portal, cfg.FeedURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || raw != "https://"+u.Host {
			return errEdgeState
		}
	}
	if (kind != "gateway" && kind != "web-terminal") || addr == "" || host == "" || strings.ContainsAny(host, ":/@?#") || get("RP_ID") == "" {
		return errEdgeState
	}
	if kind == "web-terminal" {
		cfg.BrowserAddr, cfg.BrowserOrigins = addr, []string{portal}
		if err := cfg.validateBrowser(); err != nil {
			return err
		}
	}
	feed, err := internalHTTPClient(cfg)
	if err != nil {
		return err
	}
	defer feed.CloseIdleConnections()
	feed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	tr := feed.Transport.(*http.Transport)
	key, ok := tr.TLSClientConfig.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return errors.New("edge certificate requires an Ed25519 key")
	}
	endpoint := net.JoinHostPort(host, "443")
	s := &edgeService{
		Relay: newServiceCore(cfg, log, feed), kind: kind, addr: addr, portal: portal, key: key,
		verifier: policy.Verifier{RPID: get("RP_ID"), Origins: []string{portal}},
		target:   transport.Target{Host: host, TCPAddr: endpoint, QUICAddr: endpoint, WSURL: "wss://" + host + transport.WebSocketPath},
	}
	if kind == "web-terminal" {
		s.uplink.auditOnly = true
		stopped := make(chan struct{})
		go func() { defer close(stopped); s.uplink.run(ctx) }()
		defer func() {
			<-stopped
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ProofTimeout)
			defer cancel()
			s.uplink.flush(final)
		}()
	}
	var retry time.Duration
	for ctx.Err() == nil {
		started := time.Now()
		if err = s.serveCarrier(ctx); err != nil && ctx.Err() == nil {
			if retry == 0 || time.Since(started) > time.Minute {
				log.Warn("ingress disconnected, retrying")
				retry = 3 * time.Second
			} else {
				retry = min(2*retry, 30*time.Second)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
	return nil
}

func (s *edgeService) refreshKeys(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.trust.RefreshKeys(ctx, http.DefaultClient, s.portal)
}

func (s *edgeService) serveCarrier(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err := s.refreshKeys(ctx); err != nil {
		return err
	}
	cert, err := transport.ClientCertificate(s.key, time.Now())
	if err != nil {
		return err
	}
	dialer := transport.Client{TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}}
	session, err := dialer.Dial(ctx, s.target, transport.DialOptions{})
	if err != nil {
		return err
	}
	client, err := connectedge.New(s.kind, s.key, session, &s.trust, s.verifier)
	if err != nil {
		_ = session.Close()
		return err
	}
	defer func() { _ = client.Close() }()
	done := make(chan struct{})
	go func() { defer close(done); _ = client.Run(ctx); cancel() }()
	defer func() { cancel(); <-done }()
	return s.servePrivate(ctx, client)
}

func (s *edgeService) servePrivate(ctx context.Context, client connectedge.Client) error {
	defer s.withdraw()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	handler := NewGatewayEdge(s.routes.resolve, client.DialGateway)
	if s.kind == "web-terminal" {
		handler = s.TerminalEdgeHandler(func(ctx context.Context, req TerminalEdgeRequest) (net.Conn, error) {
			return client.DialTerminal(ctx, req.MachineID, req.MachineKeyID)
		})
	}
	ln, err := listen(s.addr)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: routeHeadTimeout, BaseContext: func(net.Listener) context.Context { return ctx }}
	defer func() { _ = server.Close() }()
	exited := make(chan error, 1)
	go func() { exited <- server.Serve(ln) }()
	syncState := time.NewTicker(3 * time.Second)
	defer syncState.Stop()
	keys := time.NewTicker(time.Minute)
	defer keys.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-exited:
			return err
		case <-keys.C:
			if err := s.refreshKeys(ctx); err != nil {
				return err
			}
		case <-syncState.C:
			if err := s.refresh(ctx); err != nil {
				return err
			}
		}
	}
}

func (s *edgeService) withdraw() {
	_ = s.routes.replace(nil)
	_ = s.replaceTerminal(internalfeed.EdgeState{})
}

func (s *edgeService) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.ProofTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.FeedURL+"/internal/edge-state?kind="+url.QueryEscape(s.kind), nil)
	if err != nil {
		return err
	}
	resp, err := s.feedHTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errEdgeState
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFrameBytes+1))
	var state internalfeed.EdgeState
	if err != nil || len(raw) > maxFrameBytes || json.Unmarshal(raw, &state) != nil || state.Routes == nil || state.Machines == nil || state.TerminalKeys == nil || state.Changes == nil {
		return errEdgeState
	}
	if s.kind == "gateway" {
		if len(state.Machines)+len(state.TerminalKeys)+len(state.Changes) != 0 {
			return errEdgeState
		}
		return s.routes.replace(state.Routes)
	}
	return s.replaceTerminal(state)
}
