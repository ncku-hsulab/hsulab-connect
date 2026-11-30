// Package wordlist renders fingerprints as short words (PROTOCOL.md 12.2, D13).
//
// The word list is the EFF Short Wordlist #1 (CC BY 3.0 US), vendored unmodified in this
// directory with its NOTICE. The CLI and the dashboard use the same derivation.
package wordlist

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

//go:embed eff_short_wordlist_1.txt
var raw string

// Count is the number of words in the list.
const Count = 1296

// FingerprintWords is the number of words a fingerprint has.
const FingerprintWords = 6

// words is the list in file order, parsed once at init.
var words = parse(raw)

func parse(src string) []string {
	out := make([]string, 0, Count)
	for _, line := range strings.Split(strings.TrimSpace(src), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			panic(fmt.Sprintf("wordlist: malformed line %q", line))
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			panic(fmt.Sprintf("wordlist: malformed index %q", fields[0]))
		}
		out = append(out, fields[1])
	}
	if len(out) != Count {
		panic(fmt.Sprintf("wordlist: %d words, want %d", len(out), Count))
	}
	return out
}

// space is 1296^6, the number of distinct fingerprints.
var space = new(big.Int).Exp(big.NewInt(Count), big.NewInt(FingerprintWords), nil)

// Fingerprint returns six words for data (PROTOCOL.md 12.1a, T-A wordlist encoding fix):
//  1. interpret SHA-256(data) as a big-endian 256-bit integer,
//  2. reduce it mod 1296^6,
//  3. write six base-1296 digits, most significant first, and look each up in the list.
//
// Every word of the list can be selected. The bias of the reduction is below 2^-190.
func Fingerprint(data []byte) []string {
	indexes := Indexes(data)
	out := make([]string, FingerprintWords)
	for i, idx := range indexes {
		out[i] = words[idx]
	}
	return out
}

// Indexes returns the six base-1296 digits of the fingerprint of data, most significant first.
func Indexes(data []byte) []int {
	sum := sha256.Sum256(data)
	n := new(big.Int).SetBytes(sum[:])
	n.Mod(n, space)
	digits := make([]int, FingerprintWords)
	base := big.NewInt(Count)
	for i := FingerprintWords - 1; i >= 0; i-- {
		q, r := new(big.Int), new(big.Int)
		q.DivMod(n, base, r)
		digits[i] = int(r.Int64())
		n = q
	}
	return digits
}

// Word returns the word at index i of the list (for tests and display of known indexes).
func Word(i int) (string, bool) {
	if i < 0 || i >= len(words) {
		return "", false
	}
	return words[i], true
}
