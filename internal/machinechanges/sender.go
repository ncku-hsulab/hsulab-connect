// Package machinechanges tells Portal which machines changed, so open dashboards refetch them at once instead
// of polling (P8, PROTOCOL.md 6.2). Triggers in the database note each change in machine_changes, one row per
// machine with the kinds merged (state, policy, services, access, requests, accounts, removed). This sender
// reads the rows, adds who may see each machine, posts them in one request, and deletes what Portal took.
//
// The changes are hints, never data: Portal forwards only the machine ID and the kinds, and each page refetches
// through the API, which checks access again. A lost hint costs a refresh on the next focus or stream reconnect.
package machinechanges

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Path is Portal's P8 endpoint.
const Path = "/api/v1/connect-bridge/machine-changes"

// Limits of P8 (Portal refuses more).
const (
	// MaxChanges is the most changes one request carries.
	MaxChanges = 200
	// MaxUsers and MaxRoles bound one change's audience.
	MaxUsers = 1000
	MaxRoles = 100
)

// Timing.
const (
	// Coalesce is how long the sender waits after a wake-up before it reads, so a burst (a policy accepted with
	// its services, grants and the machine row) leaves as one request.
	Coalesce = 300 * time.Millisecond
	// Pace is the least time between two requests: at most 60 a minute, whatever the number of machines.
	Pace = time.Second
	// Fallback is the safety read while notifications arrive; Poll is the read interval while they do not.
	Fallback = 30 * time.Second
	Poll     = time.Second
	// pause is the wait after Portal refused the credential or does not know P8 yet.
	pause      = 10 * time.Minute
	maxBackoff = time.Minute
)

// relatedKinds are the kinds the people noted with a change (a former grantee, a requester, the owner of a removed
// machine) may hear. Everything else about the machine goes only to its current audience.
var relatedKinds = []string{"access", "removed", "requests"}

// Poster sends one JSON body to a Portal bridge path (notifybridge.Bridge).
type Poster interface {
	Post(ctx context.Context, path string, body []byte) (notifybridge.Response, error)
}

// Sender delivers machine changes to Portal.
type Sender struct {
	st     *store.Store
	portal Poster
	log    *slog.Logger
	now    func() time.Time

	// gate is the earliest time of the next request (Pace, Retry-After, backoff).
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

// Change is one entry of a P8 request.
type Change struct {
	MachineID string   `json:"machineId"`
	Kinds     []string `json:"kinds"`
	UserIDs   []string `json:"userIds"`
	RoleIDs   []string `json:"roleIds"`
}

// Run sends changes until ctx is done: shortly after a change is noted (Coalesce), at most once per Pace, and on
// the fallback timer.
func (s *Sender) Run(ctx context.Context) {
	// Timers follow Go 1.23 semantics (go.mod): Reset never leaves a stale value to drain.
	timer := time.NewTimer(Poll)
	defer timer.Stop()
	for {
		listening := s.st.Listening()
		woken := s.st.Wake(store.TopicMachineChange)
		next, err := s.Flush(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("machine changes flush failed", "error", err.Error())
		}
		wait := Poll
		if listening {
			wait = Fallback
		}
		if next > 0 && next < wait {
			wait = next
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-woken:
			// Let the rest of the burst land.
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

// Flush sends one request when changes are pending and the gate is open. It returns how long to wait before the
// next try when there is more to send or the gate is closed, or zero when nothing is pending.
func (s *Sender) Flush(ctx context.Context) (time.Duration, error) {
	now := s.now()
	if now.Before(s.gate) {
		return s.gate.Sub(now), nil
	}
	q := s.st.Queries()
	rows, err := q.ListMachineChanges(ctx, MaxChanges)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.MachineID)
	}
	audiences, err := q.ListMachineAudiences(ctx, ids)
	if err != nil {
		return 0, err
	}
	body, err := json.Marshal(map[string]any{"changes": Build(rows, audiences, s.log)})
	if err != nil {
		return 0, err
	}
	resp, err := s.portal.Post(ctx, Path, body)
	s.gate = now.Add(Pace)
	if err != nil {
		// Portal is unreachable: back off; Run logs the error.
		return s.retry(now, 0), err
	}
	switch resp.Status {
	case http.StatusOK:
		s.failures = 0
		return s.done(ctx, rows)
	case http.StatusBadRequest:
		// A body that does not match P8 is a bug here; resending it would fail the same way.
		s.log.Error("machine changes are invalid for portal (bug), dropped", "code", "invalid_request", "changes", len(rows))
		return s.done(ctx, rows)
	case http.StatusNotFound, http.StatusNotImplemented:
		// Portal does not know P8 yet. Pages keep their focus refresh; the hints are dropped, not kept for later.
		s.log.Warn("portal does not accept machine changes yet; dropped", "status", resp.Status)
		s.gate = now.Add(pause)
		return s.done(ctx, rows)
	case http.StatusUnauthorized, http.StatusForbidden:
		s.log.Error("machine changes credential rejected by portal", "code", "credential_rejected", "status", resp.Status)
		s.gate = now.Add(pause)
		return pause, nil
	case http.StatusTooManyRequests:
		return s.retry(now, resp.RetryAfter), nil
	default:
		return s.retry(now, 0), nil
	}
}

// done deletes the rows Portal took. A row that merged a newer change meanwhile stays and goes next time.
func (s *Sender) done(ctx context.Context, rows []db.MachineChange) (time.Duration, error) {
	left := len(rows) == MaxChanges
	for _, row := range rows {
		n, err := s.st.Queries().DeleteSentMachineChange(ctx, db.DeleteSentMachineChangeParams{MachineID: row.MachineID, Rev: row.Rev})
		if err != nil {
			return 0, err
		}
		if n == 0 {
			left = true
		}
	}
	if left {
		return s.gate.Sub(s.now()), nil
	}
	return 0, nil
}

// retry closes the gate for the backoff (1 s doubling to a minute), or for Retry-After when it is longer.
func (s *Sender) retry(now time.Time, after time.Duration) time.Duration {
	s.failures++
	wait := Pace << min(s.failures-1, 6)
	wait = min(wait, maxBackoff)
	if after > wait {
		wait = after
	}
	s.gate = now.Add(wait)
	return wait
}

// Build turns pending rows into P8 changes. Each machine's change goes to its owner and the people and roles of
// its active VIEW grants (audiences; a removed machine has none). The people and roles a trigger noted besides
// them get a second change with only the related kinds. Pure, for tests.
func Build(rows []db.MachineChange, audiences []db.ListMachineAudiencesRow, log *slog.Logger) []Change {
	byMachine := make(map[uuid.UUID]db.ListMachineAudiencesRow, len(audiences))
	for _, a := range audiences {
		byMachine[a.MachineID] = a
	}
	out := make([]Change, 0, len(rows))
	for _, row := range rows {
		var users, roles []uuid.UUID
		if a, ok := byMachine[row.MachineID]; ok {
			users = append([]uuid.UUID{a.OwnerUserID}, a.UserIds...)
			roles = a.RoleIds
		}
		users, roles = uniq(users), uniq(roles)
		kinds := slices.Sorted(slices.Values(uniqStrings(row.Kinds)))
		out = append(out, change(row.MachineID, kinds, users, roles, log))
		related := intersect(kinds, relatedKinds)
		extraUsers := without(uniq(row.UserIds), users)
		extraRoles := without(uniq(row.RoleIds), roles)
		if len(related) > 0 && len(extraUsers)+len(extraRoles) > 0 {
			out = append(out, change(row.MachineID, related, extraUsers, extraRoles, log))
		}
	}
	return out
}

func change(machine uuid.UUID, kinds []string, users, roles []uuid.UUID, log *slog.Logger) Change {
	if len(users) > MaxUsers || len(roles) > MaxRoles {
		// Portal refuses more; the people left out see the change on their next refresh.
		log.Warn("machine change audience truncated", "machine_id", machine.String(), "users", len(users), "roles", len(roles))
		users, roles = users[:min(len(users), MaxUsers)], roles[:min(len(roles), MaxRoles)]
	}
	return Change{MachineID: machine.String(), Kinds: kinds, UserIDs: strs(users), RoleIDs: strs(roles)}
}

func uniq(in []uuid.UUID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(in))
	for _, id := range in {
		if id != uuid.Nil && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func uniqStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func without(in, drop []uuid.UUID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(in))
	for _, id := range in {
		if !slices.Contains(drop, id) {
			out = append(out, id)
		}
	}
	return out
}

func intersect(kinds, allowed []string) []string {
	out := make([]string, 0, len(kinds))
	for _, k := range kinds {
		if slices.Contains(allowed, k) {
			out = append(out, k)
		}
	}
	return out
}

func strs(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}
