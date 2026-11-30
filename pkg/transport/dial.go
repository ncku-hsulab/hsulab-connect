package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// defaultOrder is the race order. Each later attempt starts one stagger later.
var defaultOrder = []Kind{KindQUIC, KindTCP, KindWS}

// Client dials relay sessions. The zero value is usable once TLS holds the client certificate.
type Client struct {
	// TLS is the base client configuration: the client certificate and, in tests, RootCAs. It is
	// used when DialOptions.TLSConfig is nil. The server name, ALPN and minimum version are set
	// per target. InsecureSkipVerify is refused.
	TLS *tls.Config
	// Memory remembers the winning transport per network. Nil disables it.
	Memory PathMemory
	// NetworkKey names the local network for Memory. Nil uses LocalNetworkKey on the TCP address.
	NetworkKey func(Target) string

	// Stagger, Budget and Reprobe override RaceStagger, RaceBudget and ReprobeInterval when set.
	Stagger time.Duration
	Budget  time.Duration
	Reprobe time.Duration
}

// Dial races the transports and returns the Session of the first to connect. It is the
// Dialer interface; DialPath returns the concrete *Path with its upgrade signal.
func (c *Client) Dial(ctx context.Context, target Target, opts DialOptions) (Session, error) {
	p, err := c.DialPath(ctx, target, opts)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// DialPath is Dial with the concrete path type. The dial context governs the dial only. The
// returned path lives until Close, or until its carriers all end.
func (c *Client) DialPath(ctx context.Context, target Target, opts DialOptions) (*Path, error) {
	base := opts.TLSConfig
	if base == nil {
		base = c.TLS
	}
	tlsConf, err := clientTLSConfig(base, target)
	if err != nil {
		return nil, err
	}
	order, key, err := c.plan(ctx, target, opts.Force)
	if err != nil {
		return nil, err
	}
	res, err := c.race(ctx, target, tlsConf, order)
	if err != nil {
		return nil, err
	}
	if c.Memory != nil && key != "" {
		c.Memory.Remember(key, res.kind)
	}
	var redial func(context.Context) (carrier, error)
	var onUpgrade func(Kind)
	if opts.Force == "" {
		redial = func(ctx context.Context) (carrier, error) {
			qctx, cancel := context.WithTimeout(ctx, c.budget())
			defer cancel()
			return c.dialCarrier(qctx, KindQUIC, target, tlsConf)
		}
	}
	if c.Memory != nil && key != "" {
		onUpgrade = func(k Kind) { c.Memory.Remember(key, k) }
	}
	return newPath(res.kind, res.car, redial, c.reprobeInterval(), onUpgrade), nil
}

// plan returns the attempt order and the memory key. A forced kind is the only attempt.
func (c *Client) plan(ctx context.Context, target Target, force Kind) ([]Kind, string, error) {
	if force != "" && !validKind(force) {
		return nil, "", fmt.Errorf("%w: %q", ErrUnknownKind, force)
	}
	key := c.networkKey(ctx, target)
	if force != "" {
		return []Kind{force}, key, nil
	}
	order := slices.Clone(defaultOrder)
	if c.Memory != nil && key != "" {
		if k, ok := c.Memory.Preferred(key); ok {
			if i := slices.Index(order, k); i > 0 {
				order = append([]Kind{k}, slices.Delete(order, i, i+1)...)
			}
		}
	}
	return order, key, nil
}

func (c *Client) networkKey(ctx context.Context, target Target) string {
	if c.NetworkKey != nil {
		return c.NetworkKey(target)
	}
	if target.TCPAddr == "" {
		return ""
	}
	key, err := LocalNetworkKey(ctx, target.TCPAddr)
	if err != nil {
		return ""
	}
	return key
}

// attemptResult is the outcome of one transport attempt in the race.
type attemptResult struct {
	kind Kind
	car  carrier
	err  error
}

// race starts the attempts with their stagger and returns the first to connect. The others are
// canceled and any session they had already opened is closed before race returns.
func (c *Client) race(ctx context.Context, target Target, tlsConf *tls.Config, order []Kind) (attemptResult, error) {
	bctx, cancel := context.WithTimeout(ctx, c.budget())
	defer cancel()

	results := make(chan attemptResult, len(order))
	var wg sync.WaitGroup
	stagger := c.stagger()
	for i, kind := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !sleepCtx(bctx, time.Duration(i)*stagger) {
				results <- attemptResult{kind: kind, err: bctx.Err()}
				return
			}
			car, err := c.dialCarrier(bctx, kind, target, tlsConf)
			results <- attemptResult{kind: kind, car: car, err: err}
		}()
	}

	var winner *attemptResult
	var errs []error
	for range order {
		r := <-results
		if r.err == nil {
			winner = &r
			break
		}
		errs = append(errs, fmt.Errorf("%s: %w", r.kind, r.err))
	}
	cancel()
	wg.Wait()
	close(results)
	for r := range results {
		if r.err == nil {
			_ = r.car.close()
		}
	}
	if winner == nil {
		return attemptResult{}, fmt.Errorf("%w: %w", ErrNoTransport, errors.Join(errs...))
	}
	return *winner, nil
}

// ErrNoTransport reports that no transport connected within the budget.
var ErrNoTransport = errors.New("transport: no transport connected")

// dialCarrier opens one carrier of the given kind.
func (c *Client) dialCarrier(ctx context.Context, kind Kind, target Target, tlsConf *tls.Config) (carrier, error) {
	switch kind {
	case KindQUIC:
		return dialQUIC(ctx, target.QUICAddr, tlsConf)
	case KindTCP:
		return dialTCP(ctx, target.TCPAddr, tlsConf)
	case KindWS:
		return dialWS(ctx, target.WSURL, tlsConf)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, kind)
	}
}

func (c *Client) stagger() time.Duration {
	if c.Stagger > 0 {
		return c.Stagger
	}
	return RaceStagger
}

func (c *Client) budget() time.Duration {
	if c.Budget > 0 {
		return c.Budget
	}
	return RaceBudget
}

func (c *Client) reprobeInterval() time.Duration {
	if c.Reprobe > 0 {
		return c.Reprobe
	}
	return ReprobeInterval
}

// sleepCtx waits for d and reports false when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
