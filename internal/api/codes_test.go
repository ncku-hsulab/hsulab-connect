package api

import (
	"strings"
	"testing"
)

// TestCodeIsUniformAndLong (audit F10): enrollment and device-link codes have 10 characters (at least 48 bits),
// every alphabet character occurs about equally often, and a typed code normalizes back.
func TestCodeIsUniformAndLong(t *testing.T) {
	counts := map[rune]int{}
	const n = 4000
	for range n {
		plain, err := newCode()
		if err != nil {
			t.Fatal(err)
		}
		code := displayCode(plain)
		if len(plain) != codeLength || code[codeLength/2] != '-' {
			t.Fatalf("code %q is not XXXXX-XXXXX", code)
		}
		if back, ok := normalizeCode(strings.ToLower(code)); !ok || back != plain {
			t.Fatalf("typed %q normalizes to %q %v", code, back, ok)
		}
		for _, c := range plain {
			counts[c]++
		}
	}
	if len(counts) != len(codeAlphabet) {
		t.Fatalf("%d of %d alphabet characters occur", len(counts), len(codeAlphabet))
	}
	want := float64(n*codeLength) / float64(len(codeAlphabet))
	for c, got := range counts {
		if float64(got) < want*0.8 || float64(got) > want*1.2 {
			t.Fatalf("character %q occurs %d times, want about %.0f", c, got, want)
		}
	}
	if networkBlock("203.0.113.9") != "203.0.113.0/24" || networkBlock("2001:db8:1:2::1") != "2001:db8:1::/48" {
		t.Fatal("network blocks are not /24 and /48")
	}
}
