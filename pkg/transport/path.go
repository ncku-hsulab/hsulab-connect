package transport

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Path is the Session returned by Dial. It holds one or more carriers, one per transport that
// is still alive:
//
//   - New streams (OpenStream) use the preferred carrier, with the others as fallback.
//   - Streams that the peer opens are accepted from every carrier (AcceptStream).
//   - After a fallback from QUIC, the path re-probes QUIC every ReprobeInterval. A successful
//     probe becomes the preferred carrier and is announced on Upgrades. The carrier it replaces
//     keeps serving the streams it already has and closes when its last stream closes.
//   - Done is closed when no carrier is left, or when Close is called.
//
// Path is safe for concurrent use.
type Path struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	done      chan struct{}
	incoming  chan Stream
	upgrades  chan Kind
	onUpgrade func(Kind)

	mu        sync.Mutex
	carriers  []*pathCarrier
	preferred *pathCarrier
	closed    bool
}

// pathCarrier is one carrier inside a Path. open and draining are guarded by Path.mu.
type pathCarrier struct {
	kind     Kind
	car      carrier
	ctx      context.Context
	cancel   context.CancelFunc
	open     int
	draining bool
}

var _ Session = (*Path)(nil)

// newPath starts a path on car. redial, when not nil, opens a QUIC carrier for the re-probe
// every interval. onUpgrade, when not nil, is called with KindQUIC after a successful probe.
func newPath(kind Kind, car carrier, redial func(context.Context) (carrier, error), interval time.Duration, onUpgrade func(Kind)) *Path {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Path{
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
		incoming:  make(chan Stream),
		upgrades:  make(chan Kind, 4),
		onUpgrade: onUpgrade,
	}
	p.mu.Lock()
	p.preferred = p.addLocked(kind, car)
	p.mu.Unlock()
	if redial != nil && interval > 0 {
		p.wg.Add(1)
		go p.reprobeLoop(interval, redial)
	}
	return p
}

// Kind reports the carrier that new streams use.
func (p *Path) Kind() Kind {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.preferred == nil {
		return ""
	}
	return p.preferred.kind
}

// PeerKeyID is empty: the relay's identity is checked by the WebPKI, not by a key ID.
func (p *Path) PeerKeyID() string { return "" }

// RemoteAddr is the zero value: a Path is a client-side session.
func (p *Path) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }

// Done is closed when the path has no carriers left or is closed.
func (p *Path) Done() <-chan struct{} { return p.done }

// Upgrades receives a Kind each time a re-probe promoted a carrier, so callers can log the move.
// It is closed when the path ends. Values are dropped when the channel is full.
func (p *Path) Upgrades() <-chan Kind { return p.upgrades }

// OpenStream opens a stream on the preferred carrier, falling back to the others on error.
func (p *Path) OpenStream(ctx context.Context) (Stream, error) {
	lastErr := ErrClosed
	for _, pc := range p.carrierOrder() {
		s, err := pc.car.openStream(ctx)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		return p.track(pc, s), nil
	}
	return nil, lastErr
}

// AcceptStream waits for a stream the peer opened on any carrier.
func (p *Path) AcceptStream(ctx context.Context) (Stream, error) {
	select {
	case s := <-p.incoming:
		return s, nil
	case <-p.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close ends every carrier and waits for the path's goroutines.
func (p *Path) Close() error {
	p.shutdown()
	p.wg.Wait()
	return nil
}

// trackedStream counts a stream against its carrier until Close is called on it.
type trackedStream struct {
	Stream
	path *Path
	pc   *pathCarrier
	once sync.Once
}

func (s *trackedStream) Close() error {
	var err error
	s.once.Do(func() {
		err = s.Stream.Close()
		s.path.release(s.pc)
	})
	return err
}

func (p *Path) carrierOrder() []*pathCarrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*pathCarrier, 0, len(p.carriers))
	if p.preferred != nil {
		out = append(out, p.preferred)
	}
	for _, pc := range p.carriers {
		if pc != p.preferred {
			out = append(out, pc)
		}
	}
	return out
}

func (p *Path) track(pc *pathCarrier, s Stream) Stream {
	p.mu.Lock()
	pc.open++
	p.mu.Unlock()
	return &trackedStream{Stream: s, path: p, pc: pc}
}

// release is called when a tracked stream closes. A draining carrier with no streams left is
// retired.
func (p *Path) release(pc *pathCarrier) {
	p.mu.Lock()
	pc.open--
	retire := pc.draining && pc.open <= 0 && p.indexLocked(pc) >= 0
	p.mu.Unlock()
	if retire {
		p.remove(pc)
	}
}

func (p *Path) indexLocked(pc *pathCarrier) int {
	return slices.Index(p.carriers, pc)
}

// addLocked registers car and starts its accept loop and its watcher.
func (p *Path) addLocked(kind Kind, car carrier) *pathCarrier {
	cctx, ccancel := context.WithCancel(p.ctx)
	pc := &pathCarrier{kind: kind, car: car, ctx: cctx, cancel: ccancel}
	p.carriers = append(p.carriers, pc)
	p.wg.Add(2)
	go p.acceptLoop(pc)
	go p.watch(pc)
	return pc
}

// acceptLoop moves streams the peer opened on pc into the path's incoming queue.
func (p *Path) acceptLoop(pc *pathCarrier) {
	defer p.wg.Done()
	for {
		s, err := pc.car.acceptStream(pc.ctx)
		if err != nil {
			return
		}
		ts := p.track(pc, s)
		select {
		case p.incoming <- ts:
		case <-pc.ctx.Done():
			_ = ts.Close()
			return
		}
	}
}

// watch removes a carrier from the path when its connection ends.
func (p *Path) watch(pc *pathCarrier) {
	defer p.wg.Done()
	select {
	case <-pc.car.done():
		p.remove(pc)
	case <-pc.ctx.Done():
	}
}

// remove drops pc from the path and closes it. The path ends when no carrier is left.
func (p *Path) remove(pc *pathCarrier) {
	p.mu.Lock()
	i := p.indexLocked(pc)
	if i < 0 {
		p.mu.Unlock()
		return
	}
	p.carriers = slices.Delete(p.carriers, i, i+1)
	if p.preferred == pc {
		p.preferred = p.fallbackLocked()
	}
	empty := len(p.carriers) == 0
	p.mu.Unlock()
	p.closeCarrier(pc)
	if empty {
		p.shutdown()
	}
}

// fallbackLocked picks the carrier for new streams after the preferred one is gone: the newest
// carrier that is not draining, or else the newest of all.
func (p *Path) fallbackLocked() *pathCarrier {
	var pick *pathCarrier
	for _, pc := range p.carriers {
		if !pc.draining {
			pick = pc
		}
	}
	if pick == nil && len(p.carriers) > 0 {
		pick = p.carriers[len(p.carriers)-1]
	}
	return pick
}

func (p *Path) closeCarrier(pc *pathCarrier) {
	pc.cancel()
	_ = pc.car.close()
}

// shutdown ends the path once. It is idempotent.
func (p *Path) shutdown() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	rest := p.carriers
	p.carriers = nil
	p.preferred = nil
	close(p.done)
	close(p.upgrades)
	p.mu.Unlock()
	p.cancel()
	for _, pc := range rest {
		p.closeCarrier(pc)
	}
}

func (p *Path) hasLive(kind Kind) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pc := range p.carriers {
		if pc.kind == kind && !pc.draining {
			return true
		}
	}
	return false
}

// promote makes car the preferred carrier. The carriers it replaces start draining. It returns
// false, and closes car, when the path has already ended.
func (p *Path) promote(kind Kind, car carrier) bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = car.close()
		return false
	}
	pc := p.addLocked(kind, car)
	p.preferred = pc
	var retired []*pathCarrier
	for _, old := range p.carriers {
		if old == pc {
			continue
		}
		old.draining = true
		if old.open <= 0 {
			retired = append(retired, old)
		}
	}
	p.carriers = slices.DeleteFunc(p.carriers, func(c *pathCarrier) bool {
		return slices.Contains(retired, c)
	})
	select {
	case p.upgrades <- kind:
	default:
	}
	p.mu.Unlock()
	for _, r := range retired {
		p.closeCarrier(r)
	}
	return true
}

// reprobeLoop tries QUIC every interval while no live QUIC carrier exists.
func (p *Path) reprobeLoop(interval time.Duration, redial func(context.Context) (carrier, error)) {
	defer p.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
		}
		if p.hasLive(KindQUIC) {
			continue
		}
		car, err := redial(p.ctx)
		if err != nil {
			continue
		}
		if p.promote(KindQUIC, car) && p.onUpgrade != nil {
			p.onUpgrade(KindQUIC)
		}
	}
}
