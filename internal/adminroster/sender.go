// Package adminroster delivers the signed administrator roster to Portal (hsulab.admin-roster/1, PROTOCOL.md 3.5.6).
//
// Connect sends the whole chain, from the genesis to the current version, in one request. Portal accepts it
// idempotently: it verifies the chain it already holds and adds what is new. So a lost delivery costs nothing: the next
// send, on the periodic resync at the latest, carries everything again. The roster is never trimmed or sent in part.
//
// Connect stores each version in admin_roster_versions. A stored version wakes this sender (store.TopicAdminRoster), so
// Portal hears about it at once; Resync repeats the send even when nothing changed.
package adminroster

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// Path is Portal's bridge endpoint for the administrator roster. It is the only place the path is written.
//
// Request: POST Path with the bridge credential (Authorization: Bearer, from HSULAB_PORTAL_BRIDGE_TOKEN), body Body:
//
//	{"versions": [Envelope...], "rosterRevokedAt": {keyId: rosterVersion}, "chainRevoked": [{keyId, revokedAtChainSeq, revokedAtHeadHash}]}
//
// Portal answers 200 (or any 2xx) once it has verified and stored the chain. Other answers are retried by this sender.
const Path = "/api/v1/connect-bridge/admin-roster"

// Body is the request body of Path. Versions is every stored version, ascending from the genesis (version 1), each the
// canonical envelope JSON that Connect verified and stored. RosterRevokedAt maps a revoked device key ID to the roster
// version current when it was revoked (0 = before any roster; an object, never null). ChainRevoked lists the same keys
// with their chain positions, which the chain proofs of the versions need (an array, never null).
type Body struct {
	Versions        []json.RawMessage `json:"versions"`
	RosterRevokedAt map[string]uint64 `json:"rosterRevokedAt"`
	ChainRevoked    []ChainRevocation `json:"chainRevoked"`
}

// Timing. Resync repeats the full send even without a change. Pause is the wait after Portal refused the credential
// or does not have the endpoint yet; a rejected body (400) is retried with the usual backoff, never dropped.
const (
	Resync     = 10 * time.Minute
	Coalesce   = 300 * time.Millisecond
	pause      = 10 * time.Minute
	minBackoff = time.Second
	maxBackoff = time.Minute
)

// Poster sends one JSON body to a Portal bridge path (notifybridge.Bridge).
type Poster interface {
	Post(ctx context.Context, path string, body []byte) (notifybridge.Response, error)
}

// Sender delivers the roster to Portal.
type Sender struct {
	st     *store.Store
	portal Poster
	log    *slog.Logger
	now    func() time.Time

	// gate is the earliest time of the next request (backoff, Retry-After, pause).
	gate     time.Time
	failures int
}

// NewSender creates the sender. now may be nil.
func NewSender(st *store.Store, portal Poster, log *slog.Logger, now func() time.Time) *Sender {
	if now == nil {
		now = time.Now
	}
	return &Sender{st: st, portal: portal, log: log, now: now}
}

// Run sends the roster at start, after each stored version (shortly after the wake-up), and every Resync.
func (s *Sender) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		woken := s.st.Wake(store.TopicAdminRoster)
		wait := s.Flush(ctx)
		if wait <= 0 || wait > Resync {
			wait = Resync
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-woken:
			// Let a burst of versions land, then send them together.
			timer.Reset(Coalesce)
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		case <-timer.C:
		}
	}
}

// Flush sends the whole chain when there is a version to send and the gate is open. It returns how long to wait before
// the next try (the gate, or a retry after a failure).
func (s *Sender) Flush(ctx context.Context) time.Duration {
	now := s.now()
	if now.Before(s.gate) {
		return s.gate.Sub(now)
	}
	rows, err := s.st.Queries().ListAdminRosterVersions(ctx)
	if err != nil {
		s.log.Warn("admin roster read failed", "error", err.Error())
		return s.retry(now, 0)
	}
	if len(rows) == 0 {
		return 0
	}
	rev, err := LoadRevocations(ctx, s.st.Queries())
	if err != nil {
		s.log.Warn("admin roster revocations read failed", "error", err.Error())
		return s.retry(now, 0)
	}
	body := Body{
		Versions:        make([]json.RawMessage, 0, len(rows)),
		RosterRevokedAt: rev.RosterRevokedAt,
		ChainRevoked:    rev.ChainList(),
	}
	for _, row := range rows {
		body.Versions = append(body.Versions, json.RawMessage(row.Envelope))
	}
	raw, err := json.Marshal(body)
	if err != nil {
		s.log.Error("admin roster body failed", "error", err.Error())
		return s.retry(now, 0)
	}
	resp, err := s.portal.Post(ctx, Path, raw)
	if err != nil {
		s.log.Warn("admin roster delivery failed", "error", err.Error())
		return s.retry(now, 0)
	}
	switch {
	case resp.Status >= 200 && resp.Status < 300:
		s.failures = 0
		s.gate = now
		s.log.Info("admin roster delivered", "versions", len(rows))
		return 0
	case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
		s.log.Error("admin roster credential rejected by portal", "code", "credential_rejected", "status", resp.Status)
		s.gate = now.Add(pause)
		return pause
	case resp.Status == http.StatusNotFound || resp.Status == http.StatusNotImplemented:
		// Portal does not have the endpoint yet. The roster is kept and sent again later.
		s.log.Warn("portal does not accept the admin roster yet", "status", resp.Status)
		s.gate = now.Add(pause)
		return pause
	case resp.Status == http.StatusTooManyRequests:
		return s.retry(now, resp.RetryAfter)
	case resp.Status == http.StatusBadRequest:
		s.log.Error("admin roster refused by portal (bug or version mismatch), retrying", "code", "invalid_request", "versions", len(rows))
		return s.retry(now, 0)
	default:
		s.log.Warn("admin roster delivery answered unexpectedly", "status", resp.Status)
		return s.retry(now, 0)
	}
}

// retry closes the gate for the backoff (1 s doubling to a minute), or for Retry-After when it is longer.
func (s *Sender) retry(now time.Time, after time.Duration) time.Duration {
	s.failures++
	wait := minBackoff << min(s.failures-1, 6)
	wait = min(wait, maxBackoff)
	if after > wait {
		wait = after
	}
	s.gate = now.Add(wait)
	return wait
}
