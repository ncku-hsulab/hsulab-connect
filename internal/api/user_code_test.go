package api

import (
	"strings"
	"testing"
)

// TestUserCodeIsUniformAndLong (audit F10): an enrollment code has 10 characters (at least 48 bits) and every
// alphabet character occurs about equally often; before, three characters never occurred.
func TestUserCodeIsUniformAndLong(t *testing.T) {
	counts := map[rune]int{}
	const n = 4000
	for range n {
		code, err := newUserCode()
		if err != nil {
			t.Fatal(err)
		}
		plain := strings.ReplaceAll(code, "-", "")
		if len(plain) != userCodeLength || code[userCodeLength/2] != '-' {
			t.Fatalf("code %q is not XXXXX-XXXXX", code)
		}
		for _, c := range plain {
			counts[c]++
		}
	}
	if len(counts) != len(userCodeAlphabet) {
		t.Fatalf("%d of %d alphabet characters occur", len(counts), len(userCodeAlphabet))
	}
	want := float64(n*userCodeLength) / float64(len(userCodeAlphabet))
	for c, got := range counts {
		if float64(got) < want*0.8 || float64(got) > want*1.2 {
			t.Fatalf("character %q occurs %d times, want about %.0f", c, got, want)
		}
	}
	if networkBlock("203.0.113.9") != "203.0.113.0/24" || networkBlock("2001:db8:1:2::1") != "2001:db8:1::/48" {
		t.Fatal("network blocks are not /24 and /48")
	}
}
