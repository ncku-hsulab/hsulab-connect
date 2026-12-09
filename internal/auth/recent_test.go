package auth

import (
	"testing"
	"time"
)

func TestRecentSignInWindowMatchesPortal(t *testing.T) {
	// Portal's packages/recent-sign-in.ts: RECENT_SIGN_IN_MS = 10 * 60_000.
	if RecentSignInWindow != 10*time.Minute {
		t.Fatalf("RecentSignInWindow = %v, want 10m (shared with Portal)", RecentSignInWindow)
	}
}

func TestRecentSignInBoundaries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cases := map[string]struct {
		authTime time.Time
		want     bool
	}{
		"just signed in":             {now, true},
		"inside the window":          {now.Add(-RecentSignInWindow + time.Second), true},
		"exactly at the window":      {now.Add(-RecentSignInWindow), true},
		"one second past the window": {now.Add(-RecentSignInWindow - time.Second), false},
		"absent auth_time":           {time.Time{}, false},
		"far in the future":          {now.Add(MaxClockSkew + time.Second), false},
	}
	for name, c := range cases {
		if got := RecentSignIn(c.authTime, now); got != c.want {
			t.Errorf("%s: RecentSignIn = %v, want %v", name, got, c.want)
		}
	}
}
