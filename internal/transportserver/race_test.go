package transportserver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// Fallback timings measured on loopback are logged. The asserted limits are the design budget
// (transport.RaceBudget 3 s) with slack for loaded CI machines.

func TestRaceQUICWinsWhenReachable(t *testing.T) {
	relay := newTestRelay(t)
	start := time.Now()
	p, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	t.Logf("QUIC win: %v", time.Since(start))
	if p.Kind() != transport.KindQUIC {
		t.Fatalf("kind = %s, want quic", p.Kind())
	}
}

func TestRaceUDPBlockedTCPWins(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	c := relay.client()
	c.Memory = memoryForTest(t)

	start := time.Now()
	p, err := c.DialPath(context.Background(), target, transport.DialOptions{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dial with UDP blocked: %v", err)
	}
	defer p.Close()
	t.Logf("UDP blocked, TCP win: %v (stagger %v)", elapsed, transport.RaceStagger)
	if elapsed >= 3500*time.Millisecond {
		t.Fatalf("fallback took %v, want < 3.5s", elapsed)
	}
	if p.Kind() != transport.KindTCP {
		t.Fatalf("kind = %s, want tcp", p.Kind())
	}
	if k, ok := c.Memory.Preferred(networkKeyOf(c, context.Background(), target)); !ok || k != transport.KindTCP {
		t.Fatalf("memory = %q,%v; want tcp remembered", k, ok)
	}
}

func TestRaceTCPBlockedQUICWins(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.TCPAddr = blackholeTCP(t)
	start := time.Now()
	p, err := relay.client().DialPath(context.Background(), target, transport.DialOptions{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dial with TCP blocked: %v", err)
	}
	defer p.Close()
	t.Logf("TCP blocked, QUIC win: %v", elapsed)
	if p.Kind() != transport.KindQUIC {
		t.Fatalf("kind = %s, want quic", p.Kind())
	}
	if elapsed >= time.Second {
		t.Fatalf("QUIC win took %v", elapsed)
	}
}

// Only the WebSocket path works (the other two are blocked), so the third attempt must win
// within the budget.
func TestRaceOnlyWebSocketReachable(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	target.TCPAddr = refusedTCP(t)
	start := time.Now()
	p, err := relay.client().DialPath(context.Background(), target, transport.DialOptions{})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dial with only WS reachable: %v", err)
	}
	defer p.Close()
	t.Logf("only WS reachable, WS win: %v", elapsed)
	if p.Kind() != transport.KindWS {
		t.Fatalf("kind = %s, want ws", p.Kind())
	}
	if elapsed >= 3500*time.Millisecond {
		t.Fatalf("WS fallback took %v", elapsed)
	}
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = exchange(t, st, []byte("ws"))
	_ = st.Close()
}

// With a remembered network, the remembered transport starts first and wins without the
// stagger, here TCP while QUIC is still waiting to start.
func TestRaceMemoryStartsRememberedTransportFirst(t *testing.T) {
	relay := newTestRelay(t)
	c := relay.client()
	c.Memory = memoryForTest(t)
	key := networkKeyOf(c, context.Background(), relay.target)
	c.Memory.Remember(key, transport.KindTCP)
	start := time.Now()
	p, err := c.DialPath(context.Background(), relay.target, transport.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	t.Logf("remembered TCP win: %v", time.Since(start))
	if p.Kind() != transport.KindTCP {
		t.Fatalf("kind = %s, want remembered tcp", p.Kind())
	}
}

func TestForcedKindDoesNotFallBack(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	start := time.Now()
	_, err := relay.client().DialPath(context.Background(), target, transport.DialOptions{Force: transport.KindQUIC})
	if err == nil {
		t.Fatal("forced QUIC succeeded with UDP blocked")
	}
	if !errors.Is(err, transport.ErrNoTransport) {
		t.Fatalf("error = %v, want transport.ErrNoTransport", err)
	}
	if elapsed := time.Since(start); elapsed > 3500*time.Millisecond {
		t.Fatalf("forced dial took %v", elapsed)
	}
}

// A forced kind never re-probes QUIC, even though QUIC is reachable and the re-probe interval
// has passed several times.
func TestForcedTCPIgnoresQUIC(t *testing.T) {
	relay := newTestRelay(t)
	c := relay.client()
	c.Reprobe = 20 * time.Millisecond
	p, err := c.DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindTCP})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	select {
	case k := <-p.Upgrades():
		t.Fatalf("forced TCP upgraded to %s", k)
	case <-time.After(300 * time.Millisecond):
	}
	if p.Kind() != transport.KindTCP {
		t.Fatalf("kind = %s, want tcp", p.Kind())
	}
}

// Everything blocked: the dial fails at the budget, not before it.
func TestDialFailsAtBudgetWhenNothingConnects(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	target.TCPAddr = blackholeTCP(t)
	target.WSURL = "wss://" + refusedTCP(t) + transport.WebSocketPath
	start := time.Now()
	_, err := relay.client().DialPath(context.Background(), target, transport.DialOptions{})
	elapsed := time.Since(start)
	if !errors.Is(err, transport.ErrNoTransport) {
		t.Fatalf("error = %v, want transport.ErrNoTransport", err)
	}
	t.Logf("nothing reachable, failure after %v", elapsed)
	if elapsed < transport.RaceBudget-100*time.Millisecond || elapsed > transport.RaceBudget+500*time.Millisecond {
		t.Fatalf("failure after %v, want about %v", elapsed, transport.RaceBudget)
	}
}

func TestDialCancelledEndsRaceEarly(t *testing.T) {
	relay := newTestRelay(t)
	target := relay.target
	target.QUICAddr = silentUDP(t).LocalAddr().String()
	target.TCPAddr = blackholeTCP(t)
	target.WSURL = "wss://" + refusedTCP(t) + transport.WebSocketPath
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := relay.client().DialPath(ctx, target, transport.DialOptions{})
	if err == nil {
		t.Fatal("canceled dial succeeded")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled dial took %v", elapsed)
	}
}

// Both QUIC and TCP connect (stagger 1 ns): exactly one wins, and the loser's session is closed,
// which the relay sees as a session ending.
func TestRaceLoserIsClosed(t *testing.T) {
	relay := newTestRelay(t)
	c := relay.client()
	c.Stagger = time.Nanosecond
	p, err := c.DialPath(context.Background(), relay.target, transport.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// The relay may accept the loser too. If it does, the loser must end on the relay side.
	deadline := time.After(1500 * time.Millisecond)
	for {
		select {
		case s := <-relay.accepted:
			if s.Kind() == p.Kind() {
				continue
			}
			select {
			case <-s.Done():
			case <-time.After(3 * time.Second):
				t.Fatalf("loser (%s) session still open on the relay", s.Kind())
			}
			return
		case <-deadline:
			return
		}
	}
}
