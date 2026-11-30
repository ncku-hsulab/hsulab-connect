package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestBridgeURLDefaultsToPortal: without HSULAB_PORTAL_BRIDGE_URL the bridge calls go to the public Portal origin.
func TestBridgeURLDefaultsToPortal(t *testing.T) {
	cfg, err := load(baseEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PortalBridgeURL != "https://portal.hsulab.net" {
		t.Fatalf("PortalBridgeURL = %q", cfg.PortalBridgeURL)
	}
}

// TestBridgeURLInClusterKeepsPublicIssuer: an in-cluster bridge URL changes only the bridge calls. The token
// issuer and JWKS origin stay public.
func TestBridgeURLInClusterKeepsPublicIssuer(t *testing.T) {
	env := baseEnv()
	env["HSULAB_PORTAL_BRIDGE_URL"] = "http://portal.hsulab-production.svc.cluster.local:8080/"
	cfg, err := load(env)
	if err != nil {
		t.Fatalf("in-cluster URL refused: %v", err)
	}
	if cfg.PortalBridgeURL != "http://portal.hsulab-production.svc.cluster.local:8080" {
		t.Fatalf("PortalBridgeURL = %q (trailing slash must be trimmed)", cfg.PortalBridgeURL)
	}
	if cfg.Issuer != "https://portal.hsulab.net" || cfg.PortalOrigin != "https://portal.hsulab.net" {
		t.Fatalf("issuer %q and origin %q must stay public", cfg.Issuer, cfg.PortalOrigin)
	}
}

// TestBridgeURLRefusesPlainHTTPOutsideCluster: a bearer token must not travel over plain http to a public name.
func TestBridgeURLRefusesPlainHTTPOutsideCluster(t *testing.T) {
	for _, bad := range []string{"http://portal.example.com", "https://portal.hsulab.net/?x=1"} {
		env := baseEnv()
		env["HSULAB_PORTAL_BRIDGE_URL"] = bad
		_, err := load(env)
		if err == nil || !strings.Contains(err.Error(), "HSULAB_PORTAL_BRIDGE_URL") {
			t.Fatalf("%s: err = %v", bad, err)
		}
	}
}

// TestMigrateNeedsDatabase: the migrate role names the missing setting and fails.
func TestMigrateNeedsDatabase(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"migrate"}, &stderr, &stderr); code != 1 {
		t.Fatalf("exit code %d without a database, want 1", code)
	}
	if err := runMigrate(context.Background(), func(string) string { return "" }, &stderr); err == nil ||
		!strings.Contains(err.Error(), "CONNECT_DATABASE_URL") {
		t.Fatalf("err = %v", err)
	}
}

// TestMigrateIsIdempotent runs the migrate role twice against the test database. The second run changes
// nothing and succeeds. It is skipped without CONNECT_TEST_DATABASE_URL.
func TestMigrateIsIdempotent(t *testing.T) {
	dsn := os.Getenv("CONNECT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CONNECT_TEST_DATABASE_URL is not set")
	}
	getenv := func(k string) string {
		switch k {
		case "CONNECT_DATABASE_URL":
			return dsn
		case "CONNECT_MIGRATIONS_DIR":
			return storetest.MigrationsDir()
		}
		return ""
	}
	var stderr bytes.Buffer
	for i := 0; i < 2; i++ {
		if err := runMigrate(context.Background(), getenv, &stderr); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
}
