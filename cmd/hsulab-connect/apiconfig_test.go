package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func baseEnv() map[string]string {
	return map[string]string{
		"CONNECT_DATABASE_URL":       "postgres://connect@db/connect?sslmode=require",
		"CONNECT_ACTION_TOKEN_KEY":   base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"CONNECT_INTERNAL_TLS_CERT":  "/tls/cert.pem",
		"CONNECT_INTERNAL_TLS_KEY":   "/tls/key.pem",
		"CONNECT_INTERNAL_CLIENT_CA": "/tls/ca.pem",
	}
}

func load(env map[string]string) (apiConfig, error) {
	return loadAPIConfig(func(k string) string { return env[k] })
}

// TestConfigValid accepts the production shape and applies the defaults.
func TestConfigValid(t *testing.T) {
	cfg, err := load(baseEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CORSOrigin != "https://portal.hsulab.net" || cfg.DBMaxConns != 10 || cfg.MigrateEnabled {
		t.Fatalf("defaults %+v", cfg)
	}
}

func TestMetricsListenAddr(t *testing.T) {
	env := baseEnv()
	cfg, err := load(env)
	if err != nil || cfg.MetricsAddr != "127.0.0.1:9101" {
		t.Fatalf("default metrics address = %q, error %v", cfg.MetricsAddr, err)
	}
	env["CONNECT_METRICS_ADDR"] = ":9101"
	cfg, err = load(env)
	if err != nil || cfg.MetricsAddr != ":9101" {
		t.Fatalf("configured metrics address = %q, error %v", cfg.MetricsAddr, err)
	}
}

// TestConfigRejects checks each bad value is reported with its variable name.
func TestConfigRejects(t *testing.T) {
	cases := map[string]struct {
		key, value, want string
	}{
		"missing database":              {"CONNECT_DATABASE_URL", "", "CONNECT_DATABASE_URL"},
		"pool over the role limit":      {"CONNECT_DB_MAX_CONNS", "25", "CONNECT_DB_MAX_CONNS"},
		"cors other origin":             {"CONNECT_CORS_ORIGIN", "https://evil.example", "CONNECT_CORS_ORIGIN"},
		"short action key":              {"CONNECT_ACTION_TOKEN_KEY", base64.StdEncoding.EncodeToString([]byte("short")), "CONNECT_ACTION_TOKEN_KEY"},
		"seal key wrong size":           {"CONNECT_SSH_CA_SEAL_KEY", base64.StdEncoding.EncodeToString(make([]byte, 16)), "CONNECT_SSH_CA_SEAL_KEY"},
		"plain http portal":             {"CONNECT_PORTAL_ORIGIN", "http://portal.example", "CONNECT_PORTAL_ORIGIN"},
		"internal listener without TLS": {"CONNECT_INTERNAL_TLS_CERT", "", "TLS"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			env := baseEnv()
			env[tc.key] = tc.value
			_, err := load(env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want mention of %q", err, tc.want)
			}
		})
	}
}
