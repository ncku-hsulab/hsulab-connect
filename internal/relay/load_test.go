package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// loadDaemons is the number of fake daemons in the load test. loadDialSlots bounds how many of them
// handshake at the same time.
const (
	loadDaemons   = 500
	loadDialSlots = 24
)

// loadKey derives a distinct test key for daemon i.
func loadKey(i int) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint32(seed[ed25519.SeedSize-4:], uint32(i+1))
	return ed25519.NewKeyFromSeed(seed)
}

// cpuSeconds returns the user and system CPU time of this process.
func cpuSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return tv(ru.Utime) + tv(ru.Stime)
}

// TestLoad500Daemons connects 500 fake daemons over QUIC. Each one sends Hello, waits for Welcome,
// and reports metrics every 200 ms for two seconds. The test checks that every machine is online and
// that every machine has a stored sample, then logs connect time, CPU, memory and goroutines. It is
// skipped with -short because it takes several seconds.
func TestLoad500Daemons(t *testing.T) {
	if testing.Short() {
		t.Skip("load test: run without -short")
	}
	r := startRelay(t, nil)
	ids := make([]string, loadDaemons)
	keys := make([]ed25519.PrivateKey, loadDaemons)
	for i := range loadDaemons {
		keys[i] = loadKey(i)
		ids[i] = uuidOf(10000 + i)
		r.feed.machineKeyItem(ids[i], keys[i].Public().(ed25519.PublicKey), ownerA)
	}
	waitFor(t, 30*time.Second, "all machine keys applied", func() bool {
		for i := range loadDaemons {
			if _, ok := r.dir.identifyMachine(transport.KeyID(keys[i].Public().(ed25519.PublicKey))); !ok {
				return false
			}
		}
		return true
	})

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	cpu0 := cpuSeconds()
	start := time.Now()

	var (
		wg       sync.WaitGroup
		welcomed atomic.Int64
		frames   atomic.Int64
		refused  atomic.Int64
		failures atomic.Int64
		mu       sync.Mutex
		firstErr error
		sessions = make([]transport.Session, loadDaemons)
	)
	// Dials are paced to dialSlots at a time. An unpaced burst of 500 handshakes overflows the QUIC
	// accept queue and is refused; the paced run is what a real reconnect spread looks like.
	dialSlots := make(chan struct{}, loadDialSlots)
	for i := range loadDaemons {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sess, err := runFakeDaemon(r, keys[i], ids[i], &welcomed, &frames, &refused, dialSlots)
			sessions[i] = sess
			if err != nil {
				failures.Add(1)
				mu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("daemon %d: %w", i, err)
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	t.Cleanup(func() {
		for _, s := range sessions {
			if s != nil {
				_ = s.Close()
			}
		}
	})
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d daemons failed; first: %v", n, firstErr)
	}
	reportPhase := time.Since(start)

	waitFor(t, 30*time.Second, "all machines online", func() bool {
		_, _, online := r.hub.carrierCounts()
		return online == loadDaemons
	})
	cpu := cpuSeconds() - cpu0
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	stored := 0
	for _, id := range ids {
		if len(r.meta.rangeSamples(id, time.Hour)) >= 1 {
			stored++
		}
	}
	if stored != loadDaemons {
		t.Fatalf("machines with a stored sample = %d, want %d", stored, loadDaemons)
	}
	if got := frames.Load(); got != int64(loadDaemons*10) {
		t.Fatalf("metrics frames sent = %d, want %d", got, loadDaemons*10)
	}
	t.Logf("load: %d daemons welcomed=%d; connect and 2 s of 5 Hz metrics took %s", loadDaemons, welcomed.Load(), reportPhase.Round(time.Millisecond))
	t.Logf("load: dial attempts refused and retried=%d (quic-go accept queue under a burst of %d)", refused.Load(), loadDaemons)
	t.Logf("load: samples ingested=%d, process CPU %.2fs over the run", r.metrics.samples.v.Load(), cpu)
	t.Logf("load: heap before %.1f MiB, after %.1f MiB; goroutines now %d", float64(before.HeapAlloc)/(1<<20), float64(after.HeapAlloc)/(1<<20), runtime.NumGoroutine())
}

// runFakeDaemon dials one daemon over QUIC, sends Hello, waits for Welcome and reports metrics. The
// session is returned so that the caller keeps it open until the check is done.
func runFakeDaemon(r *testRelay, key ed25519.PrivateKey, machineID string, welcomed, frames, refused *atomic.Int64, dialSlots chan struct{}) (transport.Session, error) {
	cert, err := transport.ClientCertificate(key, time.Now())
	if err != nil {
		return nil, err
	}
	c := &transport.Client{TLS: &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: r.pki.roots}}
	target := transport.Target{Host: testServerName, QUICAddr: r.QUICAddr().String(), TCPAddr: r.TLSAddr().String()}
	dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer dcancel()
	// A daemon retries a refused dial with backoff, as the real reconnect loop does.
	var sess transport.Session
	dialSlots <- struct{}{}
	for attempt := 0; ; attempt++ {
		sess, err = c.DialPath(dctx, target, transport.DialOptions{Force: transport.KindQUIC})
		if err == nil {
			break
		}
		if attempt >= 400 {
			return nil, err
		}
		refused.Add(1)
		time.Sleep(min(time.Duration(20+attempt*10)*time.Millisecond, 250*time.Millisecond))
	}
	octx, ocancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer ocancel()
	ctrl, err := sess.OpenStream(octx)
	if err != nil {
		return sess, err
	}
	if err := writeFrame(ctrl, &controlv1.Envelope{Body: &controlv1.Envelope_Hello{
		Hello: daemonHello(machineID, []byte(machineID[:16]), false),
	}}); err != nil {
		return sess, err
	}
	_ = ctrl.SetDeadline(time.Now().Add(20 * time.Second))
	var env controlv1.Envelope
	if err := readFrame(ctrl, &env); err != nil {
		return sess, err
	}
	_ = ctrl.SetDeadline(time.Time{})
	if env.GetWelcome() == nil {
		return sess, errors.New("first message is not Welcome")
	}
	<-dialSlots
	welcomed.Add(1)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for k := range 10 {
		<-tick.C
		env, err := signReport(key, machineID, "metrics", &controlv1.Metrics{CpuPercent: float64(k), MemoryUsedBytes: uint64(k) << 20})
		if err != nil {
			return sess, err
		}
		if err := writeFrame(ctrl, env); err != nil {
			return sess, err
		}
		frames.Add(1)
	}
	return sess, nil
}
