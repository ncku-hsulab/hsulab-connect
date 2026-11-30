package transportserver

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRoundTripEachTransport(t *testing.T) {
	relay := newTestRelay(t)
	for _, kind := range []transport.Kind{transport.KindQUIC, transport.KindTCP, transport.KindWS} {
		t.Run(string(kind), func(t *testing.T) {
			c := relay.client()
			p, err := c.DialPath(context.Background(), relay.target, transport.DialOptions{Force: kind})
			if err != nil {
				t.Fatalf("dial %s: %v", kind, err)
			}
			defer p.Close()
			if p.Kind() != kind {
				t.Fatalf("kind = %s, want %s", p.Kind(), kind)
			}
			if p.PeerKeyID() != "" {
				t.Fatalf("client PeerKeyID = %q, want empty", p.PeerKeyID())
			}

			st, err := p.OpenStream(context.Background())
			if err != nil {
				t.Fatalf("open stream: %v", err)
			}
			msg := []byte("hello " + string(kind))
			if got := exchange(t, st, msg); !bytes.Equal(got, msg) {
				t.Fatalf("echo = %q, want %q", got, msg)
			}
			_ = st.Close()

			srv := <-relay.accepted
			if srv.Kind() != kind {
				t.Fatalf("server kind = %s, want %s", srv.Kind(), kind)
			}
			if srv.PeerKeyID() != relay.clientKeyID {
				t.Fatalf("server PeerKeyID = %q, want %q", srv.PeerKeyID(), relay.clientKeyID)
			}
		})
	}
}

// The relay can open streams toward the client as well (data streams from the relay).
func TestRelayOpensStreamTowardClient(t *testing.T) {
	relay := newTestRelay(t)
	p, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindTCP})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	go echoStreams(p)
	srv := <-relay.accepted
	st, err := srv.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("from relay")
	if got := exchange(t, st, msg); !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q", got)
	}
	_ = st.Close()
}

// A client certificate for an unknown key is refused. The TLS 1.3 client finishes its handshake
// before the relay checks the certificate, so the dial can succeed and the session then ends.
func TestUnknownClientKeyIsRefused(t *testing.T) {
	relay := newTestRelay(t)
	for _, kind := range []transport.Kind{transport.KindQUIC, transport.KindTCP} {
		t.Run(string(kind), func(t *testing.T) {
			c := &transport.Client{TLS: relay.wrongClientTLS(t)}
			p, err := c.DialPath(context.Background(), relay.target, transport.DialOptions{Force: kind})
			if err != nil {
				return
			}
			defer p.Close()
			select {
			case <-p.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("session with an unknown key stayed open")
			}
		})
	}
}

// A failed mTLS check blocks the source address for FailedMTLSPenalty. The fake clock makes the
// penalty expire on demand.
func TestFailedMTLSPenalizesSourceAddress(t *testing.T) {
	relay := newTestRelay(t)
	ip := netip.MustParseAddr("127.0.0.1")

	bad := &transport.Client{TLS: relay.wrongClientTLS(t)}
	if p, err := bad.DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindTCP}); err == nil {
		<-p.Done()
		_ = p.Close()
	}
	waitFor(t, 3*time.Second, "penalty", func() bool { return relay.adm.Blocked(ip) })

	if _, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindTCP}); err == nil {
		t.Fatal("valid client was admitted during the penalty")
	}

	relay.clock.Advance(FailedMTLSPenalty + time.Second)
	p, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindTCP})
	if err != nil {
		t.Fatalf("dial after penalty: %v", err)
	}
	_ = p.Close()
}

func TestDialRejectsUnknownKind(t *testing.T) {
	relay := newTestRelay(t)
	if _, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: "udp"}); err == nil {
		t.Fatal("unknown kind was accepted")
	}
}

func TestSessionCloseEndsStreams(t *testing.T) {
	relay := newTestRelay(t)
	p, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: transport.KindQUIC})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(time.Second):
		t.Fatal("Done not closed after Close")
	}
	if _, err := st.Write([]byte("x")); err == nil {
		t.Fatal("write on a closed session succeeded")
	}
	if _, err := p.OpenStream(context.Background()); err == nil {
		t.Fatal("OpenStream on a closed path succeeded")
	}
}
