package api

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// TestPublicBodiesAreSmallAndTimed: the unauthenticated routes read at most maxPublicBodyBytes, and a client that
// trickles a body is cut off by the read deadline (audit F6).
func TestPublicBodiesAreSmallAndTimed(t *testing.T) {
	big := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(strings.Repeat("a", maxPublicBodyBytes+1)))
	var v map[string]any
	if err := readJSONLimit(big, &v, maxPublicBodyBytes); err == nil {
		t.Fatal("a public body above 16 KiB was read")
	}

	old := bodyReadTimeout
	bodyReadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { bodyReadTimeout = old })
	done := make(chan error, 1)
	srv := httptest.NewServer(bodyDeadline(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		done <- err
	})))
	defer srv.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nab"))
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a trickled body was read whole")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a trickled body held the handler past the read deadline")
	}
}
