package directory

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Leader timing. The lock is a session lock: it is held as long as its connection lives, so the leader keeps the
// connection (renewal is a ping), and it backs off with jitter instead of releasing and re-acquiring in a loop.
const (
	// leaderRetry is how often a standby tries the lock. A standby's failed attempt is the steady state, so it is
	// not logged.
	leaderRetry = 5 * time.Second
	// leaderPing is how often the leader checks that its session (and so its lock) is alive.
	leaderPing = 15 * time.Second
	// conflictBackoff is the wait after Portal answers 409: another poll holds the credential. The leader keeps the
	// lock and tries again after this, with jitter.
	conflictBackoff = 3 * time.Second
)

// jittered returns d plus up to d/2 of random extra. Retries of several replicas do not line up.
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d + rand.N(d/2+1) //nolint:gosec // retry jitter only; no security decision depends on it
}

// sleepJitter waits for a jittered d, or until ctx ends.
func (c *Client) sleepJitter(ctx context.Context, d time.Duration) {
	c.sleep(ctx, jittered(d))
}

// Run takes the leader lock and polls Portal while it holds it. A standby retries the lock every leaderRetry. The
// leader logs only transitions: acquired once, and lost once with its reason.
func (c *Client) Run(ctx context.Context) {
	for ctx.Err() == nil {
		conn, err := c.st.Pool().Acquire(ctx)
		if err != nil {
			c.sleepJitter(ctx, leaderRetry)
			continue
		}
		locked, err := tryLeaderLock(ctx, conn)
		if err != nil || !locked {
			conn.Release()
			c.sleepJitter(ctx, leaderRetry)
			continue
		}
		c.log.Info("directory leader acquired")
		apimetrics.DirectoryLeader.Set(1)
		reason := c.lead(ctx, conn)
		apimetrics.DirectoryLeader.Set(0)
		if ctx.Err() == nil {
			c.log.Warn("directory leader lost", "reason", reason)
		}
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock(hashtext($1))", LeaderLockKey)
		conn.Release()
	}
}

// tryLeaderLock attempts the session lock on conn.
func tryLeaderLock(ctx context.Context, conn *pgxpool.Conn) (bool, error) {
	var locked bool
	err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtext($1))", LeaderLockKey).Scan(&locked)
	return locked, err
}

// lead polls while the lock is held. It returns the reason the leadership ended: "session_lost" when the ping
// fails, or "shutdown" when ctx ends.
func (c *Client) lead(ctx context.Context, conn *pgxpool.Conn) string {
	leadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The ping goroutine owns conn while it runs. lead waits for it to exit before returning, so the caller can
	// release the connection without a race.
	var lost atomic.Bool
	pinged := make(chan struct{})
	go func() {
		defer close(pinged)
		t := time.NewTicker(leaderPing)
		defer t.Stop()
		for {
			select {
			case <-leadCtx.Done():
				return
			case <-t.C:
				if err := conn.Ping(leadCtx); err != nil && leadCtx.Err() == nil {
					lost.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	c.pollLoop(leadCtx)
	cancel()
	<-pinged
	if lost.Load() {
		return "session_lost"
	}
	return "shutdown"
}

// pollLoop polls Portal until ctx ends. Errors back off with jitter. Each run of identical errors is logged once, when
// it starts; the repeats are debug lines. Portal's 409 (another poll holds the credential) is not an error: the leader
// waits and polls again.
func (c *Client) pollLoop(ctx context.Context) {
	backoff := time.Second
	failing := ""
	for ctx.Err() == nil {
		err := c.PollOnce(ctx)
		if ctx.Err() == nil {
			apimetrics.DirectoryPolls.Inc(pollResult(err))
		}
		if err == nil {
			apimetrics.DirectoryLastSync.Set(float64(c.now().Unix()))
			if failing != "" {
				c.log.Info("directory poll recovered", "after", failing)
				failing = ""
			}
			backoff = time.Second
			continue
		}
		var rl *RateLimitedError
		switch {
		case errors.Is(err, ErrConflict):
			c.log.Debug("directory poll in progress elsewhere; waiting")
			c.sleepJitter(ctx, conflictBackoff)
		case errors.Is(err, ErrCredentialRejected):
			c.logFailure(&failing, "credential_rejected", "directory stream credential rejected; check the bridge credential")
			c.sleepJitter(ctx, credentialRetry)
		case errors.As(err, &rl):
			c.log.Debug("directory poll rate limited", "retry_after_seconds", int(rl.After.Seconds()))
			c.sleepJitter(ctx, rl.After)
		default:
			c.logFailure(&failing, "poll_failed", err.Error())
			c.sleepJitter(ctx, backoff)
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}
}

// pollResult names the outcome of one poll for metrics.
func pollResult(err error) string {
	var rl *RateLimitedError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrCredentialRejected):
		return "credential_rejected"
	case errors.As(err, &rl):
		return "rate_limited"
	}
	return "error"
}

// logFailure logs a failure at warn level once per run of the same failure, and at debug for its repeats.
func (c *Client) logFailure(failing *string, code, detail string) {
	if *failing == code {
		c.log.Debug("directory poll still failing", "code", code, "error", detail)
		return
	}
	*failing = code
	c.log.Warn("directory poll failed", "code", code, "error", detail)
}

func (c *Client) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
