//go:build connect2

// Command hsulab-edge serves either the private gateway or web terminal.
// Run each role in its own process with a dedicated Ed25519 certificate.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ncku-hsulab/hsulab-connect/internal/relay"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	err := relay.ServeEdge(ctx, os.Getenv, log)
	stop()
	if err != nil {
		log.Error("ingress stopped", "error", err)
		os.Exit(1)
	}
}
