package api

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIPHonoursForwardedForOnlyFromTrustedPeers(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.70.50.0/24")}}}
	cases := []struct {
		name, remote, xff, want string
	}{
		{"untrusted peer ignores header", "198.51.100.7:4000", "203.0.113.9", "198.51.100.7"},
		{"trusted peer uses rightmost untrusted entry", "10.70.50.3:443", "203.0.113.9, 10.70.50.1", "203.0.113.9"},
		{"trusted peer without header uses peer", "10.70.50.3:443", "", "10.70.50.3"},
		{"spoofed leftmost entry is not used", "10.70.50.3:443", "192.0.2.66, 203.0.113.9", "203.0.113.9"},
		{"garbage entry falls back to peer", "10.70.50.3:443", "not-an-ip", "10.70.50.3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), "POST", "/", nil)
			r.RemoteAddr = c.remote
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			if got := s.clientIP(r); got != c.want {
				t.Fatalf("clientIP = %q, want %q", got, c.want)
			}
		})
	}
}
