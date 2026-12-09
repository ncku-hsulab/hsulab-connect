package relay

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// writeOnlyStream records what the relay writes to a control stream.
type writeOnlyStream struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *writeOnlyStream) Read([]byte) (int, error) { return 0, io.EOF }
func (s *writeOnlyStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
func (s *writeOnlyStream) Close() error                  { return nil }
func (s *writeOnlyStream) CloseWrite() error             { return nil }
func (s *writeOnlyStream) SetDeadline(t time.Time) error { return nil }
func (s *writeOnlyStream) frames(t *testing.T) []*controlv1.Envelope {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	r := bytes.NewReader(s.buf.Bytes())
	var out []*controlv1.Envelope
	for r.Len() > 0 {
		var env controlv1.Envelope
		if err := readFrame(r, &env, maxFrameBytes); err != nil {
			t.Fatalf("frame %d: %v", len(out), err)
		}
		out = append(out, &env)
	}
	return out
}

var _ transport.Stream = (*writeOnlyStream)(nil)

// TestWelcomeIsTheFirstFrame: a frame another goroutine sends after admission but before Welcome is held,
// so the daemon's first frame is Welcome and the held frame follows it (the relay restart race).
func TestWelcomeIsTheFirstFrame(t *testing.T) {
	st := &writeOnlyStream{}
	c := &carrier{ctrl: st}
	early := &controlv1.Envelope{Body: &controlv1.Envelope_MetricsMode{MetricsMode: &controlv1.MetricsMode{IntervalMs: 2000}}}
	if err := c.send(early); err != nil {
		t.Fatal(err)
	}
	if n := len(st.frames(t)); n != 0 {
		t.Fatalf("a frame went out before Welcome: %d", n)
	}
	welcome := &controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: protoVersion}}}
	if err := c.welcome(welcome); err != nil {
		t.Fatal(err)
	}
	after := &controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: 7}}}
	if err := c.send(after); err != nil {
		t.Fatal(err)
	}
	got := st.frames(t)
	if len(got) != 3 {
		t.Fatalf("frames = %d, want 3", len(got))
	}
	if got[0].GetWelcome() == nil {
		t.Fatalf("first frame is not Welcome: %v", got[0])
	}
	if !proto.Equal(got[1], early) || !proto.Equal(got[2], after) {
		t.Fatalf("held frame order wrong: %v", got)
	}
}

// TestGoodbyeBeforeWelcomeIsWritten: a refused carrier gets its Goodbye at once, even though nothing
// was welcomed, and retryable reasons carry the retry hint.
func TestGoodbyeBeforeWelcomeIsWritten(t *testing.T) {
	r := &Relay{}
	st := &writeOnlyStream{}
	c := &carrier{ctrl: st}
	hint := r.retryHintMS(goodbyeNotReady, 0)
	if err := c.sendNow(goodbyeEnvelope(goodbyeNotReady, hint)); err != nil {
		t.Fatal(err)
	}
	got := st.frames(t)
	if len(got) != 1 || got[0].GetGoodbye().GetReason() != goodbyeNotReady {
		t.Fatalf("goodbye not written: %v", got)
	}
	if h := got[0].GetGoodbye().GetRetryAfterMs(); h != hint || h < retryMinMS {
		t.Fatalf("retry hint = %d, want %d (at least %d)", h, hint, retryMinMS)
	}
	if hint := r.retryHintMS(goodbyeRevoked, 1000); hint != 0 {
		t.Fatalf("final reason carries a retry hint: %d", hint)
	}
}

// TestRetryHintSpreadsWithTheFleet (PROTOCOL.md 12.27): the hint is random per carrier, at least retryMinMS, and its
// spread grows with the number of carriers turned away, up to retryMaxSpreadMS.
func TestRetryHintSpreadsWithTheFleet(t *testing.T) {
	r := &Relay{}
	spreadOf := func(fleet int) (lo, hi uint32) {
		lo = ^uint32(0)
		for range 2000 {
			h := r.retryHintMS(goodbyeShutdown, fleet)
			lo, hi = min(lo, h), max(hi, h)
		}
		return lo, hi
	}
	lo, hi := spreadOf(10)
	if lo < retryMinMS || hi >= retryMinMS+retryMinSpreadMS || hi-lo < retryMinSpreadMS/2 {
		t.Fatalf("small fleet: hints %d..%d", lo, hi)
	}
	lo, hi = spreadOf(1000)
	if lo < retryMinMS || hi < retryMinMS+3*retryMinSpreadMS/4 || hi >= retryMinMS+1000*retryPerCarrierMS {
		t.Fatalf("1000 carriers: hints %d..%d", lo, hi)
	}
	_, hi = spreadOf(100000)
	if hi >= retryMinMS+retryMaxSpreadMS || hi < retryMinMS+retryMaxSpreadMS/2 {
		t.Fatalf("large fleet: hints up to %d", hi)
	}
	// Before the relay is ready, each refusal counts toward the fleet.
	for range 5000 {
		r.retryHintMS(goodbyeNotReady, 0)
	}
	if n := r.notReadyRefused.Load(); n != 5000 {
		t.Fatalf("not-ready refusals %d", n)
	}
}
