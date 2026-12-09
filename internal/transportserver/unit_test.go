package transportserver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

func TestAdmissionTokenBucket(t *testing.T) {
	clock := newFakeClock()
	adm := NewAdmission(clock.Now)
	ip := netip.MustParseAddr("192.0.2.7")
	for i := range HandshakesPerSecondPerIP {
		if err := adm.Admit(ip); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
	}
	if err := adm.Admit(ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("11th handshake: %v, want ErrRateLimited", err)
	}
	clock.Advance(100 * time.Millisecond)
	if err := adm.Admit(ip); err != nil {
		t.Fatalf("after 100ms: %v", err)
	}
	if err := adm.Admit(ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second handshake after 100ms: %v, want ErrRateLimited", err)
	}
	// Another source address has its own bucket.
	if err := adm.Admit(netip.MustParseAddr("192.0.2.8")); err != nil {
		t.Fatalf("other address: %v", err)
	}
	// IPv4-mapped IPv6 is the same address.
	if err := adm.Admit(netip.MustParseAddr("::ffff:192.0.2.7")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("mapped address: %v, want ErrRateLimited", err)
	}
}

// TestAdmissionPenaltyBacksOff: one failed handshake blocks the source for a second; repeated failures double the
// block up to FailedMTLSPenalty, and the count is forgotten after a quiet period (audit F7).
func TestAdmissionPenaltyBacksOff(t *testing.T) {
	clock := newFakeClock()
	adm := NewAdmission(clock.Now)
	ip := netip.MustParseAddr("198.51.100.1")
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		adm.Failed(ip)
		if err := adm.Admit(ip); !errors.Is(err, ErrPenalized) {
			t.Fatalf("failure %d: %v, want ErrPenalized", i+1, err)
		}
		clock.Advance(w*time.Second - 10*time.Millisecond)
		if !adm.Blocked(ip) {
			t.Fatalf("failure %d: block ended before %v", i+1, w*time.Second)
		}
		clock.Advance(20 * time.Millisecond)
		if adm.Blocked(ip) {
			t.Fatalf("failure %d: block outlasted %v", i+1, w*time.Second)
		}
	}
	clock.Advance(failureMemory + time.Second)
	adm.Failed(ip)
	clock.Advance(FirstFailurePenalty + time.Millisecond)
	if adm.Blocked(ip) {
		t.Fatal("the failure count was not forgotten after a quiet period")
	}
}

// TestUnknownKeyPenaltyIsPerKey: an unknown key is blocked from its source, other keys and the address are not.
func TestUnknownKeyPenaltyIsPerKey(t *testing.T) {
	clock := newFakeClock()
	adm := NewAdmission(clock.Now)
	ip := netip.MustParseAddr("203.0.113.9")
	adm.FailedKey(ip, "sha256:stranger")
	if !adm.KeyBlocked(ip, "sha256:stranger") || adm.KeyBlocked(ip, "sha256:friend") || adm.Blocked(ip) {
		t.Fatal("unknown-key penalty is not scoped to the key")
	}
	if err := adm.Admit(ip); err != nil {
		t.Fatalf("the address was blocked by an unknown key: %v", err)
	}
}

// TestAdmissionTableIsBounded: spoofed or many distinct sources never grow the table past its bound, and each
// insert stays O(1) (audit F2: 40k sources took 209 µs per insert before).
func TestAdmissionTableIsBounded(t *testing.T) {
	adm := NewAdmission(nil)
	start := time.Now()
	const n = maxTrackedSources + 20000
	for i := range n {
		var b [4]byte
		b[0], b[1], b[2], b[3] = 11, byte(i>>16), byte(i>>8), byte(i)
		_ = adm.Admit(netip.AddrFrom4(b))
	}
	if got := adm.tracked(); got != maxTrackedSources {
		t.Fatalf("tracked %d sources, want the bound %d", got, maxTrackedSources)
	}
	if per := time.Since(start) / n; per > 20*time.Microsecond {
		t.Fatalf("%v per insert", per)
	}
}

// TestIPv6SourceIsSlash64: addresses in one IPv6 /64 share a bucket (audit F8).
func TestIPv6SourceIsSlash64(t *testing.T) {
	adm := NewAdmission(newFakeClock().Now)
	for i := range HandshakesPerSecondPerIP {
		a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if err := adm.Admit(a); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
	}
	if err := adm.Admit(netip.MustParseAddr("2001:db8:1:2::ffff")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("same /64: %v, want ErrRateLimited", err)
	}
	if err := adm.Admit(netip.MustParseAddr("2001:db8:1:3::1")); err != nil {
		t.Fatalf("other /64: %v", err)
	}
}

func TestAdmissionRefusesInvalidAddress(t *testing.T) {
	adm := NewAdmission(nil)
	if err := adm.Admit(netip.Addr{}); err == nil {
		t.Fatal("invalid address admitted")
	}
}

func TestBackoffSequenceAndReset(t *testing.T) {
	b := &transport.Backoff{Rand: func() float64 { return 1 }}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 32, 32}
	for i, w := range want {
		got := b.Next()
		if got != w*time.Second {
			t.Fatalf("delay %d = %v, want %v", i, got, w*time.Second)
		}
	}
	b.Connected(time.Minute)
	if b.Attempts() == 0 {
		t.Fatal("backoff reset after a short connection")
	}
	b.Connected(transport.ReconnectResetAfter)
	if got := b.Next(); got != time.Second {
		t.Fatalf("after a stable connection the delay is %v, want 1s", got)
	}
}

func TestBackoffJitterStaysInEqualJitterRange(t *testing.T) {
	low := &transport.Backoff{Rand: func() float64 { return 0 }}
	high := &transport.Backoff{Rand: func() float64 { return 0.999999 }}
	for range 10 {
		l, h := low.Next(), high.Next()
		if l < 0 || h > transport.ReconnectBackoffMax {
			t.Fatalf("delay out of range: %v %v", l, h)
		}
	}
	// Default randomness: every delay is in [base/2, base].
	var b transport.Backoff
	for i := range 8 {
		base := min(transport.ReconnectBackoffMin<<i, transport.ReconnectBackoffMax)
		d := b.Next()
		if d < base/2 || d > base {
			t.Fatalf("attempt %d: delay %v not in [%v, %v]", i, d, base/2, base)
		}
	}
}

func TestPathMemoryPersistsAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.json")
	m, err := transport.OpenPathMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	m.Remember("en0 192.168.1.0/24", transport.KindTCP)
	m.Remember("en1 10.0.0.0/8", transport.KindWS)
	m.Remember("bogus", transport.Kind("udp"))
	if err := m.Err(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %v, want 0600", info.Mode().Perm())
	}

	reopened, err := transport.OpenPathMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := reopened.Preferred("en0 192.168.1.0/24"); !ok || k != transport.KindTCP {
		t.Fatalf("reopened kind = %q,%v", k, ok)
	}
	if _, ok := reopened.Preferred("bogus"); ok {
		t.Fatal("invalid entry was stored")
	}
}

func TestPathMemoryCorruptFileIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := transport.OpenPathMemory(path)
	if err == nil {
		t.Fatal("corrupt cache reported no error")
	}
	if _, ok := m.Preferred("anything"); ok {
		t.Fatal("corrupt cache contributed entries")
	}
	m.Remember("net", transport.KindQUIC)
	if k, ok := m.Preferred("net"); !ok || k != transport.KindQUIC {
		t.Fatal("memory unusable after a corrupt cache")
	}
}

func TestLocalNetworkKeyNamesRoute(t *testing.T) {
	key, err := transport.LocalNetworkKey(context.Background(), "127.0.0.1:443")
	if err != nil {
		t.Skipf("no loopback route in this environment: %v", err)
	}
	if key == "" {
		t.Fatal("empty network key")
	}
}

// A realistic transfer through each transport. Logged throughput is the measurement; the
// assertion is only a floor that a broken flow-control setting would fail.
func TestThroughputEachTransport(t *testing.T) {
	relay := newTestRelay(t)
	const total = 16 << 20
	payload := make([]byte, 64<<10)
	for _, kind := range []transport.Kind{transport.KindQUIC, transport.KindTCP, transport.KindWS} {
		t.Run(string(kind), func(t *testing.T) {
			p, err := relay.client().DialPath(context.Background(), relay.target, transport.DialOptions{Force: kind})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			st, err := p.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			start := time.Now()
			go func() {
				for sent := 0; sent < total; {
					n, err := st.Write(payload)
					if err != nil {
						return
					}
					sent += n
				}
				_ = st.CloseWrite()
			}()
			got := 0
			buf := make([]byte, 64<<10)
			for got < total {
				n, err := st.Read(buf)
				got += n
				if err != nil {
					break
				}
			}
			elapsed := time.Since(start)
			if got != total {
				t.Fatalf("received %d of %d bytes", got, total)
			}
			mbps := float64(total) / (1 << 20) / elapsed.Seconds()
			t.Logf("%s: %.1f MiB/s (%d MiB echoed in %v)", kind, mbps, total>>20, elapsed)
			if mbps < 1 {
				t.Fatalf("throughput %.2f MiB/s is below the floor", mbps)
			}
		})
	}
}
