// Package relay implements the connect-relay service (PROTOCOL.md sections 7 and 8, design
// section 4.4): one control session per machine, opaque data streams between requesters and
// targets, HTTP_ROUTE splicing from Traefik, the connect-api feed consumer, presence and
// telemetry.
//
// The relay authenticates clients by the key ID of their mTLS certificate, forwards signed
// documents without verifying them as authorization, and applies only coarse checks. The target
// daemon is the authority for every grant.
package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/logstate"
	"github.com/ncku-hsulab/hsulab-connect/internal/transportserver"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// shutdownPoll is how often shutdown checks whether streams have finished.
const shutdownPoll = 100 * time.Millisecond

// Relay is one running connect-relay. It is created with New and run with Serve.
type Relay struct {
	cfg Config
	log *slog.Logger
	// feedFailures and uplinkFailures log the start and the end of a failure run, not every retry.
	feedFailures   logstate.Tracker
	uplinkFailures logstate.Tracker
	certs          *transportserver.CertReloader
	dir            *directory
	hub            *hub
	metrics        *relayMetrics
	meta           *metricsStore
	uplink         *uplink
	adm            *transportserver.Admission
	// uplinkMu guards the uplink queues. It is taken while hub.mu is held, never the other way.
	uplinkMu sync.Mutex
	// ready is set once Serve has started every listener and cleared when shutdown begins. It backs
	// /healthz on the metrics listener, so kubelet probes fail while the relay cannot take streams.
	ready atomic.Bool

	// feedConnected, feedLastItem (Unix seconds) and snapshotItems back the feed gauges.
	feedConnected atomic.Bool
	feedLastItem  atomic.Int64
	snapshotItems atomic.Int64
	// notReadyRefused counts the carriers turned away before the relay was ready (retryHintMS).
	notReadyRefused atomic.Int64

	feedHTTP *http.Client
	// viewRefresh wakes the AccessView refresh after an access_view hint (views.go).
	viewRefresh chan struct{}
	closing     chan struct{}
	closeOnce   sync.Once

	pc       net.PacketConn
	quicLn   *transportserver.QUICListener
	rawLn    net.Listener
	tcpLn    *transportserver.TCPListener
	tcpInner *chanListener
	wsLn     *transportserver.WSListener
	wsInner  *chanListener
	wsSrv    *http.Server
	routeLn  net.Listener
	intLn    net.Listener
	intSrv   *http.Server
	metLn    net.Listener
	metSrv   *http.Server
	// tunnelLn, tunnelSrv and tunnel serve the WebSocket tunnel; nil when TunnelAddr is empty.
	tunnelLn      net.Listener
	tunnelSrv     *http.Server
	tunnel        *transportserver.TunnelListener
	tunnelCerts   *transportserver.CertReloader
	tunnelPending *browserPending
	// browserLn and browserSrv serve the browser endpoint; nil when BrowserAddr is empty.
	browserLn    net.Listener
	browserSrv   *http.Server
	browserSlots browserSlots
	// browserPending bounds the browser connections that have not completed their hello (PROTOCOL.md 12.8).
	browserPending *browserPending
	// refusals rate-limits the audit of refused browser connections.
	refusals refusalAudit
	// notices and proofs bound what daemons make the relay forward (controllimits.go).
	notices noticeGate
	proofs  proofCache

	wg sync.WaitGroup
}

// New validates cfg, loads the certificate, binds every listener and prepares the clients. It does
// not accept connections until Serve runs.
func New(cfg Config, log *slog.Logger) (*Relay, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	certs, err := transportserver.NewCertReloader(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("relay: load certificate: %w", err)
	}
	feedHTTP, err := internalHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	r := newServiceCore(cfg, log, feedHTTP)
	r.certs = certs
	if err := r.bindListeners(); err != nil {
		r.closeListeners()
		return nil, err
	}
	return r, nil
}

// newServiceCore shares admission, audit and stream accounting with
// standalone ingress processes. No relay sockets or feed readers are started.
func newServiceCore(cfg Config, log *slog.Logger, feedHTTP *http.Client) *Relay {
	r := &Relay{
		cfg: cfg,
		log: log,

		dir:            newDirectory(),
		metrics:        newRelayMetrics(),
		adm:            transportserver.NewAdmission(cfg.admissionClock),
		browserPending: newBrowserPending(cfg.BrowserPendingLimit, cfg.BrowserPendingPerSource),
		feedHTTP:       feedHTTP,
		viewRefresh:    make(chan struct{}, 1),
		closing:        make(chan struct{}),
	}
	r.hub = newHub(r)
	r.meta = newMetricsStore(func(id string, watching bool) { r.hub.setMetricsMode(id, watching) })
	r.uplink = newUplink(r, cfg.FeedURL, feedHTTP)
	r.registerGauges()
	return r
}

// bindListeners opens every socket the relay serves.
func (r *Relay) bindListeners() error {
	// verify accepts any well-formed client key. Admission to the relay is decided after Hello, so
	// that unknown or revoked keys get a Goodbye with a reason instead of a silent handshake failure.
	verify := func(keyID string) error {
		if keyID == "" {
			return errors.New("relay: empty key ID")
		}
		return nil
	}
	pc, err := listenPacket(r.cfg.QUICAddr)
	if err != nil {
		return fmt.Errorf("relay: listen quic: %w", err)
	}
	r.pc = pc
	r.quicLn, err = transportserver.ListenQUICWithCert(pc, r.certs.GetCertificate, verify, r.adm)
	if err != nil {
		return fmt.Errorf("relay: quic listener: %w", err)
	}
	r.rawLn, err = listen(r.cfg.TLSAddr)
	if err != nil {
		return fmt.Errorf("relay: listen tls: %w", err)
	}
	r.tcpInner = newChanListener(r.rawLn.Addr())
	r.tcpLn, err = transportserver.ListenTCPWithCert(r.tcpInner, r.certs.GetCertificate, verify, r.adm)
	if err != nil {
		return fmt.Errorf("relay: tcp listener: %w", err)
	}
	r.wsInner = newChanListener(r.rawLn.Addr())
	r.wsLn, err = transportserver.NewWSListener(r.rawLn.Addr(), r.adm, verify, nil)
	if err != nil {
		return fmt.Errorf("relay: websocket listener: %w", err)
	}
	mux := http.NewServeMux()
	mux.Handle(transport.WebSocketPath, r.wsLn)
	r.wsSrv = &http.Server{Handler: mux, ReadHeaderTimeout: routeHeadTimeout}
	if r.cfg.TraefikAddr != "" {
		r.routeLn, err = listen(r.cfg.TraefikAddr)
		if err != nil {
			return fmt.Errorf("relay: listen traefik: %w", err)
		}
	}
	r.intLn, err = r.listenInternal()
	if err != nil {
		return err
	}
	r.intSrv = &http.Server{Handler: r.internalMux(), ReadHeaderTimeout: routeHeadTimeout}
	r.metLn, err = listen(r.cfg.MetricsAddr)
	if err != nil {
		return fmt.Errorf("relay: listen metrics: %w", err)
	}
	r.metSrv = &http.Server{Handler: r.metricsMux(), ReadHeaderTimeout: routeHeadTimeout}
	if r.cfg.BrowserAddr != "" {
		r.browserLn, err = listen(r.cfg.BrowserAddr)
		if err != nil {
			return fmt.Errorf("relay: listen browser: %w", err)
		}
		r.browserSrv = &http.Server{Handler: r.browserHandler(), ReadHeaderTimeout: routeHeadTimeout, MaxHeaderBytes: browserHeadLimit}
	}
	return r.bindTunnel(verify)
}

// listenInternal opens the internal API listener, with mTLS unless InsecureInternal is set.
func (r *Relay) listenInternal() (net.Listener, error) {
	ln, err := listen(r.cfg.InternalAddr)
	if err != nil {
		return nil, fmt.Errorf("relay: listen internal: %w", err)
	}
	if r.cfg.InsecureInternal {
		return ln, nil
	}
	cert, err := tls.LoadX509KeyPair(r.cfg.InternalCertFile, r.cfg.InternalKeyFile)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relay: load internal certificate: %w", err)
	}
	pool, err := loadPool(r.cfg.InternalClientCAFile)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}), nil
}

// internalHTTPClient returns the client that talks to connect-api, with mTLS unless insecure.
func internalHTTPClient(cfg Config) (*http.Client, error) {
	tr := &http.Transport{
		MaxIdleConnsPerHost:   4,
		ResponseHeaderTimeout: 40 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}
	if !cfg.InsecureInternal {
		cert, err := tls.LoadX509KeyPair(cfg.FeedCertFile, cfg.FeedKeyFile)
		if err != nil {
			return nil, fmt.Errorf("relay: load feed client certificate: %w", err)
		}
		pool, err := loadPool(cfg.FeedCAFile)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13}
	}
	return &http.Client{Transport: tr}, nil
}

// loadPool reads a PEM CA bundle.
func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // path comes from the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("relay: read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("relay: CA bundle has no certificates")
	}
	return pool, nil
}

// listen binds a TCP listener without a context: the listener outlives every request.
func listen(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", addr)
}

// listenPacket binds a UDP socket for QUIC.
func listenPacket(addr string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(context.Background(), "udp", addr)
}

// Addresses of the bound sockets, for tests and logs.
func (r *Relay) QUICAddr() net.Addr     { return r.pc.LocalAddr() }
func (r *Relay) TLSAddr() net.Addr      { return r.rawLn.Addr() }
func (r *Relay) InternalAddr() net.Addr { return r.intLn.Addr() }
func (r *Relay) MetricsAddr() net.Addr  { return r.metLn.Addr() }

// TraefikAddr is nil when the legacy gateway listener is disabled.
func (r *Relay) TraefikAddr() net.Addr {
	if r.routeLn == nil {
		return nil
	}
	return r.routeLn.Addr()
}

// BrowserAddr is the address of the browser endpoint listener, or nil when it is disabled.
func (r *Relay) BrowserAddr() net.Addr {
	if r.browserLn == nil {
		return nil
	}
	return r.browserLn.Addr()
}

// Serve runs the relay until ctx ends, then shuts down: no new sessions, a Goodbye to every
// client, a bounded wait for streams, and then every connection is closed.
func (r *Relay) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// No client is admitted before the current state is loaded: the snapshot fixes the keys,
	// policies, revocations and commands that the first Hello is checked against.
	if !r.bootFromSnapshot(ctx) {
		r.shutdown()
		return nil
	}
	r.wg.Add(11)
	go func() { defer r.wg.Done(); r.acceptLoop(ctx, r.quicLn.Accept) }()
	go func() { defer r.wg.Done(); r.acceptLoop(ctx, r.tcpLn.Accept) }()
	go func() { defer r.wg.Done(); r.acceptLoop(ctx, r.wsLn.Accept) }()
	go func() { defer r.wg.Done(); r.frontLoop() }()
	go func() { defer r.wg.Done(); r.serveHTTPSafely(r.wsSrv, tls.NewListener(r.wsInner, r.wsTLS())) }()
	if r.routeLn != nil {
		r.wg.Add(1)
		go func() { defer r.wg.Done(); r.serveRoutes(ctx, r.routeLn) }()
	}
	go func() { defer r.wg.Done(); r.serveHTTPSafely(r.intSrv, r.intLn) }()
	go func() { defer r.wg.Done(); r.serveHTTPSafely(r.metSrv, r.metLn) }()
	go func() { defer r.wg.Done(); r.runFeed(ctx) }()
	go func() { defer r.wg.Done(); r.runViewRefresh(ctx) }()
	go func() { defer r.wg.Done(); r.uplink.run(ctx) }()
	if r.browserSrv != nil {
		r.wg.Add(1)
		go func() { defer r.wg.Done(); r.serveHTTPSafely(r.browserSrv, r.browserLn) }()
	}
	if r.tunnel != nil {
		r.wg.Add(3)
		go func() { defer r.wg.Done(); r.acceptLoop(ctx, r.tunnel.Accept) }()
		go func() { defer r.wg.Done(); r.serveHTTPSafely(r.tunnelSrv, r.tunnelLn) }()
		go func() {
			defer r.wg.Done()
			r.tunnelCerts.Watch(ctx, transportserver.DefaultCertPollInterval, func(err error) {
				r.log.Warn("tunnel certificate reload failed", "error", err.Error())
			})
		}()
	}
	go func() {
		defer r.wg.Done()
		r.certs.Watch(ctx, transportserver.DefaultCertPollInterval, func(err error) {
			r.log.Warn("certificate reload failed", "error", err.Error())
		})
	}()

	r.ready.Store(true)
	<-ctx.Done()
	r.shutdown()
	r.wg.Wait()
	return nil
}

// wsTLS is the TLS configuration of the WebSocket path: ALPN http/1.1, client certificate required.
func (r *Relay) wsTLS() *tls.Config {
	return &tls.Config{
		GetCertificate: r.certs.GetCertificate,
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"http/1.1"},
		ClientAuth:     tls.RequireAnyClientCert,
	}
}

// acceptLoop serves sessions from one transport listener until ctx ends.
func (r *Relay) acceptLoop(ctx context.Context, accept func(context.Context) (transport.Session, error)) {
	for {
		sess, err := accept(ctx)
		if err != nil {
			return
		}
		go r.serveCarrier(ctx, sess)
	}
}

// serveHTTPSafely serves an http.Server and logs anything other than a clean close.
func (r *Relay) serveHTTPSafely(srv *http.Server, ln net.Listener) {
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		r.log.Error("http server stopped", "error", err.Error())
	}
}

// shutdown stops accepting, says Goodbye, waits for streams up to ShutdownGrace, then closes
// everything. It is idempotent.
func (r *Relay) shutdown() {
	r.closeOnce.Do(func() {
		r.ready.Store(false)
		close(r.closing)
		// Stop accepting on the stream listeners first. The QUIC listener closes its packet conn,
		// which would silence the Goodbye and CONNECTION_CLOSE frames, so it is closed last.
		r.closeStreamListeners()
		r.hub.goodbyeAll(goodbyeShutdown)
		deadline := time.Now().Add(r.cfg.ShutdownGrace)
		for time.Now().Before(deadline) && r.hub.pipeCount() > 0 {
			time.Sleep(shutdownPoll)
		}
		r.hub.closeAll()
		r.closeQUIC()
		fctx, cancel := context.WithTimeout(context.Background(), 3*uplinkPostLimit)
		r.uplink.flush(fctx)
		cancel()
		r.log.Info("relay stopped", "pipes_left", r.hub.pipeCount())
	})
}

// shuttingDown reports whether shutdown has started. A session admitted then gets a retryable Goodbye.
func (r *Relay) shuttingDown() bool {
	select {
	case <-r.closing:
		return true
	default:
		return false
	}
}

// Close releases the listeners without the graceful sequence. It is for tests and error paths.
func (r *Relay) Close() {
	r.shutdown()
}

// closeQUIC closes the QUIC listener and its packet conn. It runs after the Goodbye sequence.
func (r *Relay) closeQUIC() {
	if r.quicLn != nil {
		_ = r.quicLn.Close()
	}
	closeIfSet(r.pc)
}

// closeListeners closes every socket. It is used on error paths before the relay is returned.
func (r *Relay) closeListeners() {
	r.closeStreamListeners()
	r.closeQUIC()
}

// closeStreamListeners closes the TCP, WebSocket and raw listeners. Errors are ignored during shutdown.
func (r *Relay) closeStreamListeners() {
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	if r.wsLn != nil {
		_ = r.wsLn.Close()
	}
	if r.tunnel != nil {
		_ = r.tunnel.Close()
	}
	closeIfSet(r.tunnelLn)
	closeIfSet(r.tcpInner)
	closeIfSet(r.wsInner)
	closeIfSet(r.rawLn)
	closeIfSet(r.routeLn)
	closeIfSet(r.intLn)
	closeIfSet(r.metLn)
	closeIfSet(r.browserLn)
	for _, srv := range []*http.Server{r.wsSrv, r.intSrv, r.metSrv, r.browserSrv, r.tunnelSrv} {
		if srv != nil {
			_ = srv.Close()
		}
	}
}

// closeIfSet closes a listener or packet connection that may not have been bound yet. A nil
// pointer stored in an interface is not nil, so each field is checked by its concrete type.
func closeIfSet[T interface{ Close() error }](c T) {
	var zero T
	if any(c) == any(zero) {
		return
	}
	_ = c.Close()
}

// audit queues a session event for connect-api and logs it without identifiers beyond the machine.
func (r *Relay) audit(action, machineID, transport string) {
	r.log.Debug("audit", "action", action, "machine", machineID, "transport", transport)
	r.uplink.audit(action, machineID, transport)
}
