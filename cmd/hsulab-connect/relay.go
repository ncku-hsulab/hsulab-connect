package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ncku-hsulab/hsulab-connect/internal/relay"
)

// runRelay runs the connect-relay subcommand until SIGINT or SIGTERM. Configuration comes from the
// HSULAB_RELAY_* environment variables (see internal/relay.Config).
func runRelay(ctx context.Context, getenv func(string) string, stderr io.Writer) error {
	cfg, err := relay.LoadConfig(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	log := newRelayLogger(stderr, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := relay.New(cfg, log)
	if err != nil {
		return err
	}
	traefik, browser := "disabled", "disabled"
	if a := srv.TraefikAddr(); a != nil {
		traefik = a.String()
	}
	if a := srv.BrowserAddr(); a != nil {
		browser = a.String()
	}
	log.Info("relay listening",
		"quic", srv.QUICAddr().String(),
		"tls", srv.TLSAddr().String(),
		"traefik", traefik,
		"internal", srv.InternalAddr().String(),
		"metrics", srv.MetricsAddr().String(),
		"browser", browser,
	)
	return srv.Serve(ctx)
}

// newRelayLogger returns a JSON logger. Relay log lines carry stable codes and identifiers only,
// never keys, tokens or payloads.
func newRelayLogger(w io.Writer, level string) *slog.Logger {
	lvl := slog.LevelInfo
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl}))
}
