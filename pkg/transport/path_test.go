package transport

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// The path starts on TCP because QUIC is silent. When QUIC comes back, the next re-probe promotes
// it: new streams open on QUIC, a stream that is already open on TCP keeps working, and the TCP
// carrier is retired once that stream closes.
func TestReprobeMovesOnlyNewStreamsToQUIC(t *testing.T) {
	relay := newTestRelay(t)
	silent := silentUDP(t)
	addr := silent.LocalAddr().String()
	target := relay.target
	target.QUICAddr = addr

	c := relay.client()
	c.Reprobe = 50 * time.Millisecond
	c.Memory = memoryForTest(t)
	ctx := context.Background()
	p, err := c.DialPath(ctx, target, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Kind() != KindTCP {
		t.Fatalf("initial kind = %s, want tcp", p.Kind())
	}

	old, err := p.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if b := readN(t, old, 1); string(b) != "a" {
		t.Fatalf("old stream echo = %q", b)
	}

	// QUIC becomes reachable on the address it was blocked on.
	_ = silent.Close()
	pc := listenPacketRetry(t, addr)
	ql, err := ListenQUIC(pc, relay.serverCert, relay.verify, relay.adm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ql.Close() })
	relay.serve(ql)

	select {
	case k := <-p.Upgrades():
		if k != KindQUIC {
			t.Fatalf("upgrade to %s, want quic", k)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no upgrade to QUIC after the re-probe")
	}
	if p.Kind() != KindQUIC {
		t.Fatalf("kind after upgrade = %s, want quic", p.Kind())
	}
	key := c.networkKey(ctx, target)
	waitFor(t, time.Second, "memory to learn QUIC", func() bool {
		k, ok := c.Memory.Preferred(key)
		return ok && k == KindQUIC
	})

	fresh, err := p.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, fresh, []byte("new")); string(got) != "new" {
		t.Fatalf("new stream echo = %q", got)
	}
	_ = fresh.Close()

	if _, err := old.Write([]byte("b")); err != nil {
		t.Fatalf("old stream write after upgrade: %v", err)
	}
	if b := readN(t, old, 1); string(b) != "b" {
		t.Fatalf("old stream echo after upgrade = %q", b)
	}

	_ = old.Close()
	waitFor(t, 3*time.Second, "draining TCP carrier to retire", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.carriers) == 1 && p.carriers[0].kind == KindQUIC
	})
}

// Close ends the re-probe loop and every carrier.
func TestPathCloseStopsReprobe(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	c := relay.client()
	c.Reprobe = 10 * time.Millisecond
	p, err := c.DialPath(context.Background(), target, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Close took %v", elapsed)
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("Done not closed after Close")
	}
	if _, ok := <-p.Upgrades(); ok {
		t.Fatal("upgrades channel delivered after Close")
	}
}

// The re-probe must not duplicate carriers: with QUIC already live, the loop does nothing.
func TestReprobeSkipsWhileQUICIsLive(t *testing.T) {
	relay := newTestRelay(t)
	c := relay.client()
	c.Reprobe = 20 * time.Millisecond
	p, err := c.DialPath(context.Background(), relay.target, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Kind() != KindQUIC {
		t.Fatalf("kind = %s, want quic", p.Kind())
	}
	select {
	case k := <-p.Upgrades():
		t.Fatalf("unexpected upgrade to %s while QUIC is live", k)
	case <-time.After(200 * time.Millisecond):
	}
	p.mu.Lock()
	n := len(p.carriers)
	p.mu.Unlock()
	if n != 1 {
		t.Fatalf("carriers = %d, want 1", n)
	}
}

func readN(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf
}

// listenPacketRetry binds addr again after a silent socket was closed. The port may take a
// moment to be released.
func listenPacketRetry(t *testing.T, addr string) net.PacketConn {
	t.Helper()
	var last error
	var lc net.ListenConfig
	for range 50 {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err == nil {
			t.Cleanup(func() { _ = pc.Close() })
			return pc
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("rebind %s: %v", addr, last)
	return nil
}
