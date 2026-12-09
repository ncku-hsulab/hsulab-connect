package api

import (
	"crypto/rand"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

	"github.com/google/uuid"
)

// Codes a person types or reads aloud: the method A enrollment code and the device-link code (PROTOCOL.md 12.21,
// 12.24). One format for both: 10 characters from an alphabet without look-alikes, about 49.5 bits, shown as
// XXXXX-XXXXX. Stored and hashed without the dash.
const (
	// codeAlphabet has no look-alike characters (no 0, O, 1, I, L).
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLength   = 10
	// codeMissesPerMinute bounds the code lookups per user that find nothing, enrollment and device-link codes
	// together. A user over it is refused every lookup until the minute passes, so guessing is impractical; a CLI
	// polling its own code never misses.
	codeMissesPerMinute = 10
)

// newCode returns a code without its dash. Each character is drawn uniformly: random bytes at or above the largest
// multiple of the alphabet size are discarded (rejection sampling).
func newCode() (string, error) {
	n := len(codeAlphabet)
	limit := 256 - 256%n
	buf := make([]byte, 0, codeLength)
	var raw [32]byte
	for len(buf) < codeLength {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		for _, b := range raw {
			if int(b) < limit && len(buf) < codeLength {
				buf = append(buf, codeAlphabet[int(b)%n])
			}
		}
	}
	return string(buf), nil
}

// displayCode formats a stored code as XXXXX-XXXXX.
func displayCode(code string) string { return code[:codeLength/2] + "-" + code[codeLength/2:] }

// normalizeCode accepts a typed code with or without the dash or spaces, in any case. It reports false for anything
// that is not a code.
func normalizeCode(raw string) (string, bool) {
	code := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(raw))
	if len(code) != codeLength {
		return "", false
	}
	for _, c := range code {
		if !strings.ContainsRune(codeAlphabet, c) {
			return "", false
		}
	}
	return code, true
}

func codeMissKey(user uuid.UUID) string { return "code-miss:" + user.String() }

// checkCodeLookups refuses a code lookup when the user used up their misses (429).
func (s *Server) checkCodeLookups(user uuid.UUID) error {
	if retry, full := s.limits.full(codeMissKey(user), codeMissesPerMinute, time.Minute); full {
		apimetrics.RateLimit(codeMissKey(user))
		return &problemError{status: 429, code: "rate_limited", title: "Too many requests", retryAfter: retry}
	}
	return nil
}

// chargeCodeMiss counts a lookup that found no code of the user.
func (s *Server) chargeCodeMiss(user uuid.UUID) {
	_, _ = s.limits.allow(codeMissKey(user), codeMissesPerMinute, time.Minute)
}
