package api

import (
	"testing"
	"time"
)

// TestSessionSignedIssuedAtWindow: a document signed with a browser session key may be at most two minutes old (H5),
// and at most 30 seconds ahead of Connect's clock.
func TestSessionSignedIssuedAtWindow(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"fresh", now.Add(-30 * time.Second), true},
		{"just inside two minutes", now.Add(-119 * time.Second), true},
		{"backdated beyond two minutes", now.Add(-3 * time.Minute), false},
		{"ahead within skew", now.Add(20 * time.Second), true},
		{"ahead beyond skew", now.Add(time.Minute), false},
	}
	for _, c := range cases {
		if got := recentSessionIssuedAt(c.at, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
