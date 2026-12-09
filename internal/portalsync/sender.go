// Package portalsync delivers Connect's device-key state to Portal over the bridge: the signed device-key revocations
// (RevocationPath, protocol v0.9) and each user's current chain root (ChainRootsPath).
//
// Connect sends the full set on every flush, so a lost delivery costs nothing: the next send, on the periodic resync at
// the latest, carries everything again. Portal keys each item and ignores what it already holds (idempotent).
//
// A stored revocation or chain-root change wakes this sender (store.TopicPortalSync), so Portal hears about it at once.
package portalsync

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// RevocationPath is Portal's bridge endpoint for the device-key revocations (protocol v0.9).
//
// Request: POST RevocationPath with the bridge credential, body RevocationBody:
//
//	{"revocations": [RevocationItem...]}
const RevocationPath = "/api/v1/connect-bridge/revocations"

// ChainRootsPath is Portal's bridge endpoint for each user's current chain root. Connect sends the full set on every flush,
// separately from the revocations; a chain reset or enrollment wakes the sender at once. Portal signs the roots into the
// directory snapshot, and a daemon accepts a policy signer or chain proof only when its root is the user's current one.
//
// Request: POST ChainRootsPath with the bridge credential, body ChainRootsBody:
//
//	{"chainRoots": [ChainRootItem...]}
//
// Portal answers 2xx with {"stored": n, "refused": [{..., "code": "..."}]}: each refused entry is one that Portal did not
// store. The whole batch is delivered; refused entries are logged once and counted (PortalRefusalMetrics), and the next
// full send carries them again. A 409 answer is not a per-entry refusal: it is retried like any other failure.
const ChainRootsPath = "/api/v1/connect-bridge/chain-roots"

// RevocationBody is the request body of RevocationPath: every revoked device key, in user and chain order.
type RevocationBody struct {
	Revocations []RevocationItem `json:"revocations"`
}

// ChainRootsBody is the request body of ChainRootsPath: every user's current chain root.
type ChainRootsBody struct {
	ChainRoots []ChainRootItem `json:"chainRoots"`
}

// ChainRootItem is one user's current chain root: rootKeyId is the key ID of its root row, generation the chain generation.
type ChainRootItem struct {
	UserID     string `json:"userId"`
	RootKeyID  string `json:"rootKeyId"`
	Generation int32  `json:"generation"`
}

// RevocationItem is one revoked device key. ChainSeq and HeadHash are its position (the chain length, and the head at that
// length). Envelope is the canonical signed hsulab.key-revocation/1 document, present when the revocation was signed.
// Reason is the reason an unsigned revocation has no document (legacy, directory, reset, carried, superseded); empty when
// signed.
type RevocationItem struct {
	UserID   string          `json:"userId"`
	KeyID    string          `json:"keyId"`
	ChainSeq uint64          `json:"chainSeq"`
	HeadHash string          `json:"headHash"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
	Reason   string          `json:"reason,omitempty"`
}

// Timing. Resync repeats the full send even without a change. Pause is the wait after Portal refused the credential or does
// not have the endpoint yet; a rejected body (400) is retried with the usual backoff, never dropped.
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

// Sender delivers the device-key state to Portal.
type Sender struct {
	st     *store.Store
	portal Poster
	log    *slog.Logger
	now    func() time.Time

	// gate is the earliest time of the next request (backoff, Retry-After, pause).
	gate     time.Time
	failures int

	// warned holds the (path, entry, code) refusals already logged, so each is logged once. It is reset when it grows past
	// maxWarned, which only repeats the logs.
	warned map[string]bool
}

// maxWarned bounds the refusals remembered for logging.
const maxWarned = 10000

// NewSender creates the sender. now may be nil.
func NewSender(st *store.Store, portal Poster, log *slog.Logger, now func() time.Time) *Sender {
	if now == nil {
		now = time.Now
	}
	return &Sender{st: st, portal: portal, log: log, now: now}
}

// Run sends the state at start, after each stored change (shortly after the wake-up), and every Resync.
func (s *Sender) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		woken := s.st.Wake(store.TopicPortalSync)
		wait := s.Flush(ctx)
		if wait <= 0 || wait > Resync {
			wait = Resync
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-woken:
			// Let a burst of changes land, then send them together.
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

// Flush sends the full revocation set and then the chain roots, each when the gate is open. It returns how long to wait
// before the next try (the gate, or a retry after a failure).
func (s *Sender) Flush(ctx context.Context) time.Duration {
	now := s.now()
	if now.Before(s.gate) {
		return s.gate.Sub(now)
	}
	recs, err := devicechain.LoadRevokedKeys(ctx, s.st.Queries())
	if err != nil {
		s.log.Warn("revocation read failed", "error", err.Error())
		return s.retry(now, 0)
	}
	rev := RevocationBody{Revocations: make([]RevocationItem, 0, len(recs))}
	for _, r := range recs {
		// Only signed documents are pushed (C-2): an unsigned revocation has no document Portal can check.
		if r.Envelope == nil {
			continue
		}
		rev.Revocations = append(rev.Revocations, RevocationItem{
			UserID: r.UserID.String(), KeyID: r.KeyID, ChainSeq: r.ChainSeq, HeadHash: r.HeadHash,
			Envelope: r.Envelope, Reason: r.Unsigned,
		})
	}
	raw, err := json.Marshal(rev)
	if err != nil {
		s.log.Error("revocation body failed", "error", err.Error())
		return s.retry(now, 0)
	}
	if wait, ok := s.deliver(ctx, now, RevocationPath, raw, "revocations", len(rev.Revocations)); !ok {
		return wait
	}
	roots, err := s.st.Queries().ListCurrentChainRoots(ctx)
	if err != nil {
		s.log.Warn("chain root read failed", "error", err.Error())
		return s.retry(now, 0)
	}
	cr := ChainRootsBody{ChainRoots: make([]ChainRootItem, 0, len(roots))}
	for _, r := range roots {
		cr.ChainRoots = append(cr.ChainRoots, ChainRootItem{
			UserID: r.UserID.String(), RootKeyID: policy.KeyIDFor(r.PublicKey), Generation: r.ChainGeneration,
		})
	}
	rawRoots, err := json.Marshal(cr)
	if err != nil {
		s.log.Error("chain roots body failed", "error", err.Error())
		return s.retry(now, 0)
	}
	if wait, ok := s.deliver(ctx, now, ChainRootsPath, rawRoots, "chain roots", len(cr.ChainRoots)); !ok {
		return wait
	}
	return 0
}

// deliver posts one body and applies Portal's answer to the gate. It reports ok only for a 2xx answer; otherwise it returns
// the wait before the next try.
func (s *Sender) deliver(ctx context.Context, now time.Time, path string, raw []byte, what string, count int) (time.Duration, bool) {
	resp, err := s.portal.Post(ctx, path, raw)
	if err != nil {
		s.log.Warn(what+" delivery failed", "error", err.Error())
		return s.retry(now, 0), false
	}
	switch {
	case resp.Status >= 200 && resp.Status < 300:
		s.failures = 0
		s.gate = now
		s.noteRefused(path, what, resp.Body)
		s.log.Info(what+" delivered", "count", count)
		return 0, true
	case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
		s.log.Error(what+" credential rejected by portal", "code", "credential_rejected", "status", resp.Status)
		s.gate = now.Add(pause)
		return pause, false
	case resp.Status == http.StatusNotFound || resp.Status == http.StatusNotImplemented:
		// Portal does not have the endpoint yet. The data is kept and sent again later.
		s.log.Warn("portal does not accept "+what+" yet", "status", resp.Status)
		s.gate = now.Add(pause)
		return pause, false
	case resp.Status == http.StatusTooManyRequests:
		return s.retry(now, resp.RetryAfter), false
	case resp.Status == http.StatusBadRequest:
		s.log.Error(what+" refused by portal (bug or version mismatch), retrying", "code", "invalid_request", "count", count)
		return s.retry(now, 0), false
	default:
		s.log.Warn(what+" delivery answered unexpectedly", "status", resp.Status)
		return s.retry(now, 0), false
	}
}

// noteRefused reads the per-entry refusals of a 2xx answer. A body that is not in that shape refuses nothing. An entry is
// logged at WARN once per (path, entry, code) and counted in every call.
func (s *Sender) noteRefused(path, what string, body []byte) {
	var answer struct {
		Refused []map[string]any `json:"refused"`
	}
	if len(body) == 0 || json.Unmarshal(body, &answer) != nil {
		return
	}
	for _, entry := range answer.Refused {
		code, _ := entry["code"].(string)
		if code == "" {
			code = "unknown"
		}
		id := refusedEntryID(entry)
		refusals.add(path, code)
		key := path + "\x00" + id + "\x00" + code
		if s.warned == nil || len(s.warned) >= maxWarned {
			s.warned = map[string]bool{}
		}
		if s.warned[key] {
			continue
		}
		s.warned[key] = true
		s.log.Warn("portal refused a "+what+" entry", "code", code, "entry", id, "path", path)
	}
}

// refusedEntryID names an entry by its public identifiers (user, key and root IDs); it holds no key material.
func refusedEntryID(entry map[string]any) string {
	var parts []string
	for _, field := range []string{"userId", "keyId", "rootKeyId"} {
		if v, ok := entry[field].(string); ok && v != "" {
			parts = append(parts, field+"="+v)
		}
	}
	if len(parts) == 0 {
		return "unidentified"
	}
	return strings.Join(parts, " ")
}

// refusalCounter counts Portal's per-entry refusals by bridge path and code. It is process-wide: one Connect process runs one
// sender of each kind.
type refusalCounter struct {
	mu     sync.Mutex
	counts map[[2]string]uint64
}

var refusals = &refusalCounter{counts: map[[2]string]uint64{}}

func (c *refusalCounter) add(path, code string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[[2]string{path, code}]++
}

// PortalRefusalMetrics returns the Prometheus text of hsulab_connect_portal_refused_total, one series per bridge path and
// refusal code.
func PortalRefusalMetrics() string {
	refusals.mu.Lock()
	keys := make([][2]string, 0, len(refusals.counts))
	snapshot := make(map[[2]string]uint64, len(refusals.counts))
	for k, v := range refusals.counts {
		keys = append(keys, k)
		snapshot[k] = v
	}
	refusals.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	var b strings.Builder
	b.WriteString("# HELP hsulab_connect_portal_refused_total Entries Portal refused inside a 2xx bridge answer, by path and code.\n")
	b.WriteString("# TYPE hsulab_connect_portal_refused_total counter\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "hsulab_connect_portal_refused_total{path=%s,code=%s} %d\n",
			promtext.QuoteLabel(k[0]), promtext.QuoteLabel(k[1]), snapshot[k])
	}
	return b.String()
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
