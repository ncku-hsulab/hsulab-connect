package api

import (
	"testing"
	"time"
)

// TestRecentIssuedAt pins the registration clock of terminal keys, session keys and browser-signed documents
// (PROTOCOL.md 12.8): at most 5 minutes old, and at most 30 seconds ahead of Connect's clock.
func TestRecentIssuedAt(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"now", now, true},
		{"4m59s old", now.Add(-4*time.Minute - 59*time.Second), true},
		{"5m1s old", now.Add(-5*time.Minute - time.Second), false},
		{"30s ahead", now.Add(30 * time.Second), true},
		{"31s ahead", now.Add(31 * time.Second), false},
		{"5m ahead", now.Add(5 * time.Minute), false},
	}
	for _, tc := range cases {
		if got := recentIssuedAt(tc.at, now); got != tc.want {
			t.Errorf("%s: recentIssuedAt = %v, want %v", tc.name, got, tc.want)
		}
	}
}
