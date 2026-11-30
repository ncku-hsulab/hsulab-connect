package noise

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/pkg/transport"
)

// pipeStream adapts net.Pipe (an in-memory, synchronous duplex) to transport.Stream. net.Pipe has
// no half-close, so CloseWrite closes the whole pipe end.
type pipeStream struct{ net.Conn }

func (p pipeStream) CloseWrite() error { return p.Close() }

var _ transport.Stream = pipeStream{}

// pair returns two connected in-memory streams: ini for the initiator, res for the responder.
func pair(t *testing.T) (ini, res transport.Stream) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return pipeStream{a}, pipeStream{b}
}

func keypair(t *testing.T) Keypair {
	t.Helper()
	k, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type outcome struct {
	conn *Conn
	err  error
}

// handshake runs Initiate and Respond concurrently. The initiator pins pinned as the responder key.
func handshake(ini, res transport.Stream, initiator, responder Keypair, pinned []byte, iniPrologue, resPrologue []byte, auth Authorize) (outcome, outcome) {
	var wg sync.WaitGroup
	var a, b outcome
	wg.Add(2)
	go func() {
		defer wg.Done()
		c, err := Initiate(context.Background(), ini, initiator, pinned, iniPrologue)
		a = outcome{c, err}
	}()
	go func() {
		defer wg.Done()
		c, err := Respond(context.Background(), res, responder, resPrologue, auth)
		b = outcome{c, err}
	}()
	wg.Wait()
	return a, b
}

var prologue = []byte(`{"kind":"FORWARD","service":"jupyter","port":8888}`)

func connected(t *testing.T) (ini, res *Conn, iniKey, resKey Keypair) {
	t.Helper()
	is, rs := pair(t)
	iniKey, resKey = keypair(t), keypair(t)
	a, b := handshake(is, rs, iniKey, resKey, resKey.Public, prologue, prologue, nil)
	if a.err != nil || b.err != nil {
		t.Fatalf("handshake: initiator %v, responder %v", a.err, b.err)
	}
	return a.conn, b.conn, iniKey, resKey
}

func TestRoundTripAndKeys(t *testing.T) {
	ini, res, iniKey, resKey := connected(t)
	if !bytes.Equal(ini.RemoteStatic(), resKey.Public) {
		t.Fatal("initiator sees the wrong responder key")
	}
	if !bytes.Equal(res.RemoteStatic(), iniKey.Public) {
		t.Fatal("responder sees the wrong initiator key")
	}
	go func() { _, _ = ini.Write([]byte("hello from the laptop")) }()
	got := make([]byte, len("hello from the laptop"))
	if _, err := io.ReadFull(res, got); err != nil || string(got) != "hello from the laptop" {
		t.Fatalf("responder read %q, %v", got, err)
	}
	go func() { _, _ = res.Write([]byte("pong")) }()
	back := make([]byte, 4)
	if _, err := io.ReadFull(ini, back); err != nil || string(back) != "pong" {
		t.Fatalf("initiator read %q, %v", back, err)
	}
}

// A payload spanning several frames is split and reassembled; then a long run of small messages
// pushes both directions past RekeyFrames, so rekeying is exercised on both ends.
func TestLargePayloadAndRekey(t *testing.T) {
	ini, res, _, _ := connected(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), (3*MaxPlaintext)/16+7)
	errc := make(chan error, 1)
	go func() {
		_, err := ini.Write(big)
		errc <- err
	}()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(res, got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("large payload corrupted")
	}

	const n = RekeyFrames + 10
	go func() {
		for range n {
			if _, err := res.Write([]byte{1}); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 1)
	for i := range n {
		if _, err := io.ReadFull(ini, buf); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
}

// A relay or attacker that substitutes its own responder key cannot complete the handshake:
// the first message is encrypted to the pinned key.
func TestWrongResponderKeyFails(t *testing.T) {
	is, rs := pair(t)
	initiator, attacker, pinned := keypair(t), keypair(t), keypair(t)
	a, b := handshake(is, rs, initiator, attacker, pinned.Public, prologue, prologue, nil)
	if a.err == nil || b.err == nil {
		t.Fatalf("expected both sides to fail, got initiator %v, responder %v", a.err, b.err)
	}
}

// The relay rewrites the header: the prologue differs, so the responder cannot authenticate msg1.
func TestHeaderSwapRejected(t *testing.T) {
	is, rs := pair(t)
	initiator, responder := keypair(t), keypair(t)
	swapped := []byte(`{"kind":"FORWARD","service":"ssh","port":8888}`)
	a, b := handshake(is, rs, initiator, responder, responder.Public, prologue, swapped, nil)
	if !errors.Is(b.err, ErrHandshake) {
		t.Fatalf("responder accepted a swapped header: %v", b.err)
	}
	if a.err == nil {
		t.Fatal("initiator completed a handshake the responder rejected")
	}
}

// Authorize sees the initiator's static key before the responder answers. A refusal sends
// nothing, so the initiator sees the stream end.
func TestRefusedBeforeAnswer(t *testing.T) {
	is, rs := pair(t)
	initiator, responder := keypair(t), keypair(t)
	var seen []byte
	auth := func(static []byte) error {
		seen = static
		return errors.New("not granted")
	}
	a, b := handshake(is, rs, initiator, responder, responder.Public, prologue, prologue, auth)
	if !errors.Is(b.err, ErrRefused) {
		t.Fatalf("responder error = %v, want ErrRefused", b.err)
	}
	if !bytes.Equal(seen, initiator.Public) {
		t.Fatal("authorize did not see the initiator's static key")
	}
	if !errors.Is(a.err, ErrRefused) {
		t.Fatalf("initiator error = %v, want ErrRefused", a.err)
	}
}

// Authorize with a nil error lets the handshake complete.
func TestAuthorizedCompletes(t *testing.T) {
	is, rs := pair(t)
	initiator, responder := keypair(t), keypair(t)
	a, b := handshake(is, rs, initiator, responder, responder.Public, prologue, prologue, func([]byte) error { return nil })
	if a.err != nil || b.err != nil {
		t.Fatalf("handshake: %v, %v", a.err, b.err)
	}
}

// corruptAt flips the last byte of the nth write made through it (1-based).
type corruptAt struct {
	transport.Stream
	mu    sync.Mutex
	count int
	at    int
}

func (s *corruptAt) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.count++
	hit := s.count == s.at
	s.mu.Unlock()
	if hit {
		q := bytes.Clone(p)
		q[len(q)-1] ^= 0x01
		return s.Stream.Write(q)
	}
	return s.Stream.Write(p)
}

// Each Noise message is one Write call. Write 1 from the initiator is the first handshake message,
// write 2 is the first transport frame. Flipping a bit there must end the responder's read.
func TestTamperedFrameEndsRead(t *testing.T) {
	is, rs := pair(t)
	initiator, responder := keypair(t), keypair(t)
	tampered := &corruptAt{Stream: is, at: 2}
	a, b := handshake(tampered, rs, initiator, responder, responder.Public, prologue, prologue, nil)
	if a.err != nil || b.err != nil {
		t.Fatalf("handshake: %v, %v", a.err, b.err)
	}
	// net.Pipe writes block until read, so the write runs beside the read.
	go func() { _, _ = a.conn.Write([]byte("transfer 100")) }()
	if _, err := b.conn.Read(make([]byte, 64)); !errors.Is(err, ErrHandshake) {
		t.Fatalf("tampered frame read error = %v, want authentication failure", err)
	}
}

func TestCloseEndsRead(t *testing.T) {
	ini, res, _, _ := connected(t)
	_ = ini.Close()
	done := make(chan error, 1)
	go func() {
		_, err := res.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read after peer close returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read did not end after the peer closed")
	}
}

func TestBadPinnedKeyLength(t *testing.T) {
	is, _ := pair(t)
	if _, err := Initiate(context.Background(), is, keypair(t), []byte("short"), prologue); err == nil {
		t.Fatal("accepted a pinned key of the wrong length")
	}
}

func TestKeypairFromPrivate(t *testing.T) {
	k := keypair(t)
	d, err := KeypairFromPrivate(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.Public, k.Public) {
		t.Fatal("derived public key differs")
	}
	if _, err := KeypairFromPrivate([]byte("short")); err == nil {
		t.Fatal("accepted a short private key")
	}
}
