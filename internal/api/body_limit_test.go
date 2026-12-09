package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestBodyLimitIsSixteenMiB: envelopes with 8 chain proofs of 1024 links need the 16 MiB body bound. A body above it is
// refused with 413 body_too_large, and one at the bound is read whole.
func TestBodyLimitIsSixteenMiB(t *testing.T) {
	if maxBodyBytes != 16<<20 {
		t.Fatalf("maxBodyBytes = %d, want 16 MiB", maxBodyBytes)
	}
	at := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(strings.Repeat("a", maxBodyBytes)))
	raw, err := readRaw(at)
	if err != nil || len(raw) != maxBodyBytes {
		t.Fatalf("body at the limit: len %d, err %v", len(raw), err)
	}

	over := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(strings.Repeat("a", maxBodyBytes+1)))
	_, err = readRaw(over)
	var pe *problemError
	if !errors.As(err, &pe) || pe.status != http.StatusRequestEntityTooLarge || pe.code != "body_too_large" {
		t.Fatalf("body above the limit: %v, want 413 body_too_large", err)
	}
}
