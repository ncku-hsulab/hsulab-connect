package relay

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestControlBucket: a flood of control messages is cut to the burst, then to the rate (audit F5).
func TestControlBucket(t *testing.T) {
	var b controlBucket
	now := time.Unix(1000, 0)
	allowed := 0
	for range 1000 {
		if b.take(now) {
			allowed++
		}
	}
	if allowed != int(controlBurst) {
		t.Fatalf("allowed %d of a burst, want %d", allowed, int(controlBurst))
	}
	now = now.Add(time.Second)
	allowed = 0
	for range 1000 {
		if b.take(now) {
			allowed++
		}
	}
	if allowed != int(controlRate) {
		t.Fatalf("allowed %d after 1 s, want %d", allowed, int(controlRate))
	}
}

// TestGrantNoticeGate: a repeated notice is forwarded once, and notices are rate-limited per owner without
// affecting another owner (audit F5).
func TestGrantNoticeGate(t *testing.T) {
	var g noticeGate
	now := time.Unix(1000, 0)
	if !g.allow("m1", "", []byte("n"), now) || g.allow("m1", "", []byte("n"), now) {
		t.Fatal("a repeated notice was forwarded twice")
	}
	allowed := 0
	for i := range 100 {
		if g.allow("m1", "", []byte{byte(i), 1}, now) {
			allowed++
		}
	}
	if allowed != grantNoticeBurst-1 {
		t.Fatalf("one machine forwarded %d distinct notices at once, want %d", allowed, grantNoticeBurst-1)
	}
	if !g.allow("m2", "", []byte("n"), now) {
		t.Fatal("another machine was limited")
	}
	if !g.allow("m1", "", []byte("later"), now.Add(grantNoticeEvery)) {
		t.Fatal("the bucket did not refill")
	}
	// Machines of one owner share the owner's bucket.
	for i := range grantNoticeBurst {
		g.allow("o-m"+string(rune('a'+i)), "owner", []byte("x"), now)
	}
	if g.allow("o-mz", "owner", []byte("x"), now) {
		t.Fatal("an owner's machines exceeded the owner's rate together")
	}
}

// TestDirectoryProofCoalesced: many machines asking at once cause one connect-api request (audit F5).
func TestDirectoryProofCoalesced(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(50 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(directoryProofDoc{
			Body: "{}", Signature: strings.Repeat("A", 86), KID: "k", JWKS: json.RawMessage(`{"keys":[]}`),
		})
	}))
	defer srv.Close()
	r := &Relay{cfg: Config{FeedURL: srv.URL}, feedHTTP: srv.Client()}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, err := r.sharedDirectoryProof(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := r.sharedDirectoryProof(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d connect-api requests for 51 proof requests, want 1", n)
	}
}

// TestDirectoryProofLimits: a snapshot with many revocations by long chains reaches the daemons, up to one control frame.
func TestDirectoryProofLimits(t *testing.T) {
	size := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Every character is escaped, so the answer is twice as large as the body.
		_ = json.NewEncoder(w).Encode(directoryProofDoc{
			Body: strings.Repeat(`"`, size), Signature: strings.Repeat("A", 86), KID: "k", JWKS: json.RawMessage(`{"keys":[]}`),
		})
	}))
	defer srv.Close()
	r := &Relay{cfg: Config{FeedURL: srv.URL}, feedHTTP: srv.Client()}

	size = proofMaxBody
	b, err := r.fetchDirectoryProof(t.Context())
	if err != nil {
		t.Fatalf("the largest snapshot: %v", err)
	}
	if err := writeFrame(io.Discard, &controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: b.body, Signature: b.signature, Kid: b.kid,
	}}}); err != nil {
		t.Fatalf("the largest snapshot does not fit a frame: %v", err)
	}
	size++
	if _, err := r.fetchDirectoryProof(t.Context()); err == nil {
		t.Fatal("a snapshot that fits no frame was taken")
	}
}
