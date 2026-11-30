// Package leases renews TEMPORARY route leases through Portal's batched endpoint (P4). Persistent
// machine routes are never renewed, and a missed batch never deletes them.
package leases

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/logstate"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// Limits from P4: one call per 60 s, at most 1,000 route IDs.
const (
	Interval  = 60 * time.Second
	MaxIDs    = 1000
	renewPath = "/api/v1/connect-bridge/leases/renew"
)

// HolderSource reports the route IDs whose holder (a CLI or machine session) is connected now.
// The relay presence feed (S4) provides it; until then no routes are renewed.
type HolderSource func(ctx context.Context) ([]uuid.UUID, error)

// Renewer runs the batched renewal.
type Renewer struct {
	st      *store.Store
	bridge  *notifybridge.Bridge
	holders HolderSource
	log     *slog.Logger
	now     func() time.Time
	last    time.Time
	// failures logs the start and the end of a failure run, not every retry.
	failures logstate.Tracker
}

// NewRenewer creates the renewer. holders may be nil (nothing is renewed).
func NewRenewer(st *store.Store, bridge *notifybridge.Bridge, holders HolderSource, log *slog.Logger, now func() time.Time) *Renewer {
	if now == nil {
		now = time.Now
	}
	return &Renewer{st: st, bridge: bridge, holders: holders, log: log, now: now}
}

// Run renews once per Interval until ctx is done.
func (r *Renewer) Run(ctx context.Context) {
	t := time.NewTicker(Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Renew(ctx); err != nil && ctx.Err() == nil {
				if r.failures.Fail("renew", err.Error()) {
					r.log.Warn("lease renewal failed", "error", err.Error())
				} else {
					r.log.Debug("lease renewal still failing", "error", err.Error())
				}
			} else if err == nil && r.failures.Recover("renew") {
				r.log.Info("lease renewal recovered")
			}
		}
	}
}

// Renew sends at most one batch, and only when the rate limit allows it.
func (r *Renewer) Renew(ctx context.Context) error {
	if r.holders == nil || r.bridge == nil {
		return nil
	}
	if !r.last.IsZero() && r.now().Sub(r.last) < Interval {
		return nil
	}
	connected, err := r.holders(ctx)
	if err != nil {
		return err
	}
	leased, err := r.st.Queries().ListLeasedRouteIDs(ctx, MaxIDs)
	if err != nil {
		return err
	}
	leasedSet := map[uuid.UUID]bool{}
	for _, id := range leased {
		leasedSet[id] = true
	}
	var ids []string
	for _, id := range connected {
		if leasedSet[id] && len(ids) < MaxIDs {
			ids = append(ids, id.String())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	r.last = r.now()
	body, err := json.Marshal(map[string]any{"routeIds": ids})
	if err != nil {
		return err
	}
	resp, err := r.bridge.Post(ctx, renewPath, body)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK && resp.Status != http.StatusNoContent && resp.Status != http.StatusAccepted {
		return fmt.Errorf("lease renew status %d", resp.Status)
	}
	return nil
}
