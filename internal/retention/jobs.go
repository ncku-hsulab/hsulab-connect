// Package retention runs the Connect housekeeping: request expiry every minute, and the 30-day
// retention of requests, revocations, grants, audit events and expired enrollments hourly
// (design section 4.1, PROTOCOL.md section 9).
package retention

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Retention is the age after which finished rows are deleted.
const Retention = 30 * 24 * time.Hour

// SessionsPerMachine caps a machine's activity rows within the retention window: a busy
// self-hosted service writes one row per connection, so the newest rows win.
const SessionsPerMachine = 5000

// Job runs the periodic work.
type Job struct {
	st  *store.Store
	log *slog.Logger
	now func() time.Time
}

// New creates the job. now may be nil.
func New(st *store.Store, log *slog.Logger, now func() time.Time) *Job {
	if now == nil {
		now = time.Now
	}
	return &Job{st: st, log: log, now: now}
}

// Run executes expiry each minute and retention each hour until ctx is done.
func (j *Job) Run(ctx context.Context) {
	expiry := time.NewTicker(time.Minute)
	defer expiry.Stop()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	j.safe("expire", func() error { return j.ExpireRequests(ctx) })
	j.safe("grant-expiry", func() error { return j.ExpireGrants(ctx) })
	j.safe("grant-notices", func() error { return j.NotifyGrantLifecycle(ctx) })
	j.safe("retention", func() error { return j.Sweep(ctx) })
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			j.safe("expire", func() error { return j.ExpireRequests(ctx) })
			j.safe("grant-expiry", func() error { return j.ExpireGrants(ctx) })
			j.safe("grant-notices", func() error { return j.NotifyGrantLifecycle(ctx) })
			j.safe("tombstones", func() error { return j.ReapTombstones(ctx) })
		case <-hourly.C:
			j.safe("retention", func() error { return j.Sweep(ctx) })
		}
	}
}

func (j *Job) safe(name string, fn func() error) {
	if err := fn(); err != nil && j.st != nil {
		j.log.Warn("retention job failed", "job", name, "error", err.Error())
	}
}

// ExpireGrants records the expiry of every grant whose time has passed (PROTOCOL.md 12.15). The relay ends the grant's
// streams and the daemons refuse it, as they do for a revocation, without waiting for a policy change.
func (j *Job) ExpireGrants(ctx context.Context) error {
	return j.st.InTx(ctx, func(q *db.Queries) error {
		n, err := accesschange.ExpireGrants(ctx, q, j.now())
		if err != nil {
			return err
		}
		if n > 0 {
			j.log.Info("grant expiries recorded", "count", n)
		}
		return nil
	})
}

// ExpireRequests moves every overdue pending decision to EXPIRED (PROTOCOL.md 12.16) and tells the requester of each
// access request.
func (j *Job) ExpireRequests(ctx context.Context) error {
	return j.st.InTx(ctx, func(q *db.Queries) error {
		rows, err := pending.Expire(ctx, q, j.now())
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.Kind != pending.KindAccessRequest {
				continue
			}
			machineID := r.MachineID.UUID
			data := map[string]any{"requestId": r.ID.String(), "machineId": machineID.String(), "status": "EXPIRED"}
			if name := notifybridge.MachineName(ctx, q, machineID); name != "" {
				data["machineName"] = name
			}
			if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
				ID:        notifybridge.TopicAccessDecided + ":" + r.ID.String() + ":EXPIRED",
				Topic:     notifybridge.TopicAccessDecided,
				Recipient: r.UserID.String(),
				Data:      data,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// grantEndedLookback bounds how far back grant_ended is re-checked. Event IDs are per grant, so a
// repeated check is a no-op while the outbox row exists; the lookback only covers a stopped job.
const grantEndedLookback = 24 * time.Hour

// NotifyGrantLifecycle queues access_expiring one hour before a user grant expires, and grant_ended
// once it has expired or been revoked. Both use one event ID per grant, so repeated runs and
// retries never notify twice. Grants without a user grantee (role grants) are not notified here.
func (j *Job) NotifyGrantLifecycle(ctx context.Context) error {
	now := j.now()
	return j.st.InTx(ctx, func(q *db.Queries) error {
		expiring, err := q.ListGrantsNeedingExpiryNotice(ctx)
		if err != nil {
			return err
		}
		for _, g := range expiring {
			if continued, err := accessContinues(ctx, q, g); err != nil {
				return err
			} else if continued {
				continue
			}
			data := map[string]any{
				"grantId": g.ID.String(), "machineId": g.MachineID.String(),
				"expiresAt": g.ExpiresAt.Time.UTC().Format(time.RFC3339),
			}
			if name := notifybridge.MachineName(ctx, q, g.MachineID); name != "" {
				data["machineName"] = name
			}
			if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
				ID:        notifybridge.TopicAccessExpired + ":" + g.ID.String(),
				Topic:     notifybridge.TopicAccessExpired,
				Recipient: g.GranteeUserID.UUID.String(),
				Data:      data,
			}); err != nil {
				return err
			}
		}
		ended, err := q.ListGrantsEndedForNotice(ctx, pgTS(now.Add(-grantEndedLookback)))
		if err != nil {
			return err
		}
		for _, g := range ended {
			if continued, err := accessContinues(ctx, q, g); err != nil {
				return err
			} else if continued {
				continue
			}
			reason := "expired"
			if g.RevokedAt.Valid {
				reason = "revoked"
			}
			data := map[string]any{"grantId": g.ID.String(), "machineId": g.MachineID.String(), "reason": reason}
			if name := notifybridge.MachineName(ctx, q, g.MachineID); name != "" {
				data["machineName"] = name
			}
			if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
				ID:        notifybridge.TopicGrantEnded + ":" + g.ID.String(),
				Topic:     notifybridge.TopicGrantEnded,
				Recipient: g.GranteeUserID.UUID.String(),
				Data:      data,
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// accessContinues reports whether an extension of g lasts at least as long as g. The person's access then does not end
// with g, and the extension's own end is the one to tell (PROTOCOL.md 12.29).
func accessContinues(ctx context.Context, q *db.Queries, g db.MachineGrant) (bool, error) {
	held, err := q.ListGrantsForMachine(ctx, g.MachineID)
	if err != nil {
		return false, err
	}
	return grants.Continued(held, g), nil
}

// ReapTombstones drops removed machines' tombstones once their account removal settled or expired.
func (j *Job) ReapTombstones(ctx context.Context) error {
	if j.st == nil {
		return nil
	}
	_, err := j.st.Queries().DeleteSettledTombstones(ctx)
	return err
}

// Sweep deletes rows older than the retention window. Audit events stay 30 days as well.
func (j *Job) Sweep(ctx context.Context) error {
	cutoff := j.now().Add(-Retention)
	q := j.st.Queries()
	steps := []func() (int64, error){
		// Decided requests, signing requests, device links and confirmations go 30 days after their decision.
		func() (int64, error) { return q.DeleteFinishedPendingDecisionsBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteFeedItemsBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteFinishedGrantsBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteClearedAccessChangesBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteAuditEventsBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteEnrollmentsExpiredBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteJoinTokensExpiredBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteRevokedSessionsExpiredBefore(ctx, pgTS(j.now())) },
		func() (int64, error) { return q.DeleteActionTokensExpiredBefore(ctx, pgTS(j.now())) },
		func() (int64, error) { return q.DeleteBridgeOutboxDoneBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteMachineAliasesBefore(ctx, pgTS(cutoff)) },
		// Session activity and removal documents are kept 30 days (PROTOCOL.md 12.1a, T-B2).
		func() (int64, error) { return q.DeleteMachineSessionsBefore(ctx, pgTS(cutoff)) },
		func() (int64, error) { return q.DeleteMachineSessionsOverCap(ctx, SessionsPerMachine) },
		func() (int64, error) { return q.DeleteAccountRemovalDocumentsBefore(ctx, pgTS(cutoff)) },
		// Browser session keys last at most 30 days; their rows go 30 days after expiry (PROTOCOL.md 12.3.9).
		func() (int64, error) { return q.DeleteSessionKeysExpiredBefore(ctx, pgTS(cutoff)) },
		// Web terminal keys last at most 8 hours; their rows go 30 days after expiry (PROTOCOL.md 12.8).
		func() (int64, error) { return q.DeleteTerminalKeysExpiredBefore(ctx, pgTS(cutoff)) },
	}
	for _, step := range steps {
		if _, err := step(); err != nil {
			return err
		}
	}
	return nil
}

func pgTS(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
