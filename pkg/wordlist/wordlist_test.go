package wordlist

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

const vectorFile = "../../testdata/vectors/wordlist.json"

func TestListShape(t *testing.T) {
	if len(words) != Count {
		t.Fatalf("got %d words", len(words))
	}
	if w, _ := Word(0); w != "acid" {
		t.Fatalf("first word %q", w)
	}
	seen := map[string]bool{}
	for _, w := range words {
		if seen[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seen[w] = true
	}
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Suite string `json:"suite"`
		Cases []struct {
			Name    string   `json:"name"`
			Input   string   `json:"input"`
			Indexes []int    `json:"indexes"`
			Words   []string `json:"words"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.Suite != "wordlist" || len(file.Cases) == 0 {
		t.Fatalf("suite %q with %d cases", file.Suite, len(file.Cases))
	}
	for _, c := range file.Cases {
		in, err := base64.RawURLEncoding.DecodeString(c.Input)
		if err != nil {
			t.Fatalf("%s: input: %v", c.Name, err)
		}
		got := Fingerprint(in)
		if !slices.Equal(got, c.Words) {
			t.Errorf("%s: words %v, want %v", c.Name, got, c.Words)
		}
		if len(c.Indexes) != FingerprintWords {
			t.Errorf("%s: %d indexes", c.Name, len(c.Indexes))
		}
		for i, idx := range c.Indexes {
			if w, _ := Word(idx); w != c.Words[i] {
				t.Errorf("%s: index %d maps to %q, want %q", c.Name, idx, w, c.Words[i])
			}
		}
	}
}

func TestFingerprintIsSixWords(t *testing.T) {
	got := Fingerprint([]byte("x"))
	if len(got) != FingerprintWords || strings.TrimSpace(got[0]) == "" {
		t.Fatalf("fingerprint %v", got)
	}
}

// TestIndexesReachEveryWord checks that the high part of the list (1024-1295, which the old 10-bit
// encoding could never select) is reachable, and that Indexes agrees with Fingerprint.
func TestIndexesReachEveryWord(t *testing.T) {
	high := 0
	for i := range 4096 {
		var in [4]byte
		in[0], in[1], in[2], in[3] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		idx := Indexes(in[:])
		if len(idx) != FingerprintWords {
			t.Fatalf("indexes %v", idx)
		}
		for j, d := range idx {
			if d < 0 || d >= Count {
				t.Fatalf("digit %d out of range", d)
			}
			if d >= 1024 {
				high++
			}
			if w, _ := Word(d); w != Fingerprint(in[:])[j] {
				t.Fatalf("Indexes and Fingerprint disagree")
			}
		}
	}
	if high == 0 {
		t.Fatal("no digit in 1024-1295 among 4096 inputs")
	}
}
