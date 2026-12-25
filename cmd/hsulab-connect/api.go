package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/leases"
	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/portalkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/portalsync"
	"github.com/ncku-hsulab/hsulab-connect/internal/retention"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// runAPI starts the Connect API, its internal listeners and the background workers. It returns
// when ctx is canceled, after a bounded graceful shutdown.
func runAPI(ctx context.Context, getenv func(string) string, stderr io.Writer) error {
	cfg, err := loadAPIConfig(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	log := newLogger(stderr, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// A new pod's first dials can be refused until network policy admits it; wait instead of crash-looping.
	if err := waitForDatabase(ctx, cfg.DatabaseURL, migrateConnectWait, log); err != nil {
		return err
	}
	if cfg.MigrateEnabled {
		if err := store.MigrateWithSession(ctx, cfg.DatabaseURL, os.DirFS(cfg.MigrationsDir), migrateSession); err != nil {
			return err
		}
		log.Info("migrations applied at startup (CONNECT_MIGRATE=true)")
	} else {
		log.Info("startup migrations off (CONNECT_MIGRATE is not true); run `hsulab-connect migrate` first")
	}
	st, err := store.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return err
	}
	defer st.Close()
	// One pooled connection stays on LISTEN so the feed and the outbox senders wake on new rows (store.Wake). It is
	// stopped before the pool closes, which waits for it.
	listenCtx, stopListening := context.WithCancel(ctx)
	defer stopListening()
	go st.Listen(listenCtx, log)

	keys := auth.NewJWKSSource(cfg.PortalOrigin+"/.well-known/connect-token-keys.json", nil, nil)
	verifier := auth.NewVerifier(auth.VerifierConfig{Issuer: cfg.Issuer, Audience: cfg.Audience}, keys, nil)

	var signer api.SSHSigner
	if len(cfg.SSHCASealKey) > 0 {
		authority, err := sshca.Open(ctx, st, cfg.SSHCASealKey, cfg.SSHCACreate, nil)
		if err != nil {
			return fmt.Errorf("ssh CA: %w", err)
		}
		signer = authority
	} else {
		log.Warn("SSH certificates disabled: CONNECT_SSH_CA_SEAL_KEY is not set")
	}

	relayMetrics := metricsSource(cfg, log)
	var dashboardMetrics api.MetricsSource
	if relayMetrics != nil {
		dashboardMetrics = relayMetrics
	}
	apiServer := api.New(api.Config{
		Audience:            cfg.Audience,
		Issuer:              cfg.Issuer,
		CORSOrigin:          cfg.CORSOrigin,
		WebAuthnRPID:        cfg.WebAuthnRPID,
		WebAuthnOrigins:     cfg.WebAuthnOrigins,
		ActionTokenKey:      cfg.ActionTokenKey,
		PublicAPIBase:       cfg.PublicAPIBase,
		LatestDaemonVersion: cfg.LatestDaemonVersion,
		PortalOrigin:        cfg.PortalOrigin,
		TrustedProxies:      cfg.TrustedProxyCIDRs,
		ChainResetNotify:    cfg.ChainResetNotify,
		AuthorityNotify:     cfg.AuthorityNotify,
	}, api.Deps{MeshSigner: meshSigner(cfg), Store: st, Verifier: verifier, Logger: log, SSH: signer, Metrics: dashboardMetrics, MemberKey: portalkeys.NewMembers(cfg.PortalBridgeURL, nil).Key})

	public := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	internal, err := internalServer(cfg, st, log)
	if err != nil {
		return err
	}

	metrics := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           api.MetricsHandler(st, relayMetrics),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	if cfg.BridgeToken == "" {
		log.Warn("Portal bridge disabled: HSULAB_PORTAL_BRIDGE_TOKEN is not set")
	} else {
		startWorkers(ctx, cfg, st, log)
	}
	go retention.New(st, log, nil).Run(ctx)
	go apiServer.RunDenialFinalizer(ctx)

	errc := make(chan error, 3)
	go func() {
		log.Info("api listening", "addr", cfg.ListenAddr)
		errc <- ignoreClosed(public.ListenAndServe())
	}()
	go func() {
		log.Info("internal listening", "addr", cfg.InternalListenAddr)
		if cfg.InternalTLSCert != "" {
			errc <- ignoreClosed(internal.ListenAndServeTLS("", ""))
			return
		}
		errc <- ignoreClosed(internal.ListenAndServe())
	}()

	go func() {
		log.Info("metrics listening", "addr", cfg.MetricsAddr)
		errc <- ignoreClosed(metrics.ListenAndServe())
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		if err != nil {
			log.Error("server stopped", "error", err.Error())
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdown)
	_ = internal.Shutdown(shutdown)
	_ = metrics.Shutdown(shutdown)
	return nil
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// internalServer serves the feed and presence and audit receivers. With TLS configured the listener
// requires a client certificate from the internal CA (mTLS between connect-api and connect-relay).
func internalServer(cfg apiConfig, st *store.Store, log *slog.Logger) (*http.Server, error) {
	// Share one proof cache for machine signers and dedicated service
	// identities. Neither is distributed on the local plaintext test feed.
	proofs := meshSigner(cfg)
	srv := &http.Server{
		Addr:              cfg.InternalListenAddr,
		Handler:           internalfeed.WithMeshSigner(st, log, proofs),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	if cfg.InternalTLSCert == "" {
		return srv, nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.InternalTLSCert, cfg.InternalTLSKey)
	if err != nil {
		return nil, fmt.Errorf("internal TLS: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.InternalClientCA)
	if err != nil {
		return nil, fmt.Errorf("internal client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("internal client CA has no certificates")
	}
	if cfg.EdgeClientCA != "" {
		raw, e := os.ReadFile(cfg.EdgeClientCA)
		if e != nil {
			return nil, fmt.Errorf("edge CA: %w", e)
		}
		edge := x509.NewCertPool()
		if !edge.AppendCertsFromPEM(raw) || proofs == nil {
			return nil, errors.New("edge service requires a dedicated CA and Portal bridge")
		}
		relayRoots := pool.Clone()
		pool.AppendCertsFromPEM(raw)
		srv.Handler = separateEdgeClients(relayRoots, edge, srv.Handler, internalfeed.EdgeHandler(st, log, proofs))
	}
	srv.TLSConfig = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	return srv, nil
}

// startWorkers runs the Portal bridge consumers and senders.
func startWorkers(ctx context.Context, cfg apiConfig, st *store.Store, log *slog.Logger) {
	// On start, Portal gets the full service set of every machine, so its routes can be rebuilt from scratch
	// (P5, services_changed). The queue is durable, so a restart before delivery sends it again.
	if n, err := machineevents.EnqueueServicesResync(ctx, st.Queries()); err != nil {
		log.Error("services resync failed", "error", err.Error())
	} else {
		log.Info("services resync queued", "machines", n)
	}
	bridge := notifybridge.NewBridge(cfg.PortalBridgeURL, cfg.BridgeToken)
	go directory.NewClient(st, cfg.PortalBridgeURL, cfg.BridgeToken, log, nil).Run(ctx)
	go notifybridge.NewDispatcher(st, bridge, log, nil).Run(ctx)
	go machineevents.NewDispatcher(st, bridge, log, nil).Run(ctx)
	// Open dashboards hear about machine changes through Portal's realtime channel (P8).
	go notifybridge.NewMachineChangeSender(st, bridge, log, nil).Run(ctx)
	// Device-key revocations and chain roots go to Portal after each change and every ten minutes.
	go portalsync.NewSender(st, bridge, log, nil).Run(ctx)
	go leases.NewRenewer(st, bridge, nil, log, nil).Run(ctx)
}

func newLogger(w io.Writer, level string) *slog.Logger {
	lv := slog.LevelInfo
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lv}))
}

// metricsSource returns the relay-backed metrics reader, or nil when no relay is configured.
func metricsSource(cfg apiConfig, log *slog.Logger) *api.RelayMetrics {
	if cfg.RelayInternalURL == "" {
		log.Warn("dashboard metrics disabled: CONNECT_RELAY_INTERNAL_URL is not set")
		return nil
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if cfg.RelayClientCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.RelayClientCert, cfg.RelayClientKey)
		if err != nil {
			log.Error("relay client certificate", "code", "relay_client_cert")
			return nil
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
		if cfg.RelayCA != "" {
			caPEM, err := os.ReadFile(cfg.RelayCA)
			pool := x509.NewCertPool()
			if err != nil || !pool.AppendCertsFromPEM(caPEM) {
				log.Error("relay CA", "code", "relay_ca")
				return nil
			}
			tlsCfg.RootCAs = pool
		}
		client.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	}
	return api.NewRelayMetrics(cfg.RelayInternalURL, client)
}

func meshSigner(cfg apiConfig) *meshsigner.Client {
	if cfg.BridgeToken == "" || cfg.InternalTLSCert == "" {
		return nil
	}
	return meshsigner.New(notifybridge.NewBridge(cfg.PortalBridgeURL, cfg.BridgeToken))
}
