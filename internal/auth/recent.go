package auth

import "time"

// RecentSignInWindow is how recently a person must have proved who they are to do a high-risk action
// (owner decision 2026-12-03). It is the same value as Portal's packages/recent-sign-in.ts; the test in
// recent_test.go pins it.
const RecentSignInWindow = 10 * time.Minute

// RecentSignIn reports whether authTime (the token's auth_time) is within RecentSignInWindow of now.
// An absent (zero) auth_time is never recent.
func RecentSignIn(authTime, now time.Time) bool {
	if authTime.IsZero() {
		return false
	}
	d := now.Sub(authTime)
	return d >= -MaxClockSkew && d <= RecentSignInWindow
}
