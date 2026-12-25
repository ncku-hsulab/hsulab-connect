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
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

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
//
// The answer is the one of ChainRootsPath: Portal names each entry it did not store in "refused" and stores the others.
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
// store. The whole batch is delivered; refused entries are logged once and counted (hsulab_connect_bridge_refused_total), and the next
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
// Reason is the reason an unsigned revocation has no document (legacy, directory, reset, carried); empty when
// signed.
type RevocationItem struct {
	UserID   string          `json:"userId"`
	KeyID    string          `json:"keyId"`
	ChainSeq uint64          `json:"chainSeq"`
	HeadHash string          `json:"headHash"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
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

// Flush sends all signed revocations and then the chain roots, when the gate is open. A set that cannot be read or a body
// that Portal refuses holds back none of the others (PROTOCOL.md 12.35, rule 10). It returns how long to wait before the
// next try: 0 when Portal took everything.
func (s *Sender) Flush(ctx context.Context) time.Duration {
	now := s.now()
	if now.Before(s.gate) {
		return s.gate.Sub(now)
	}
	revocations, err := s.revocations(ctx)
	complete := err == nil
	if err != nil {
		s.log.Warn("revocation read failed", "error", err.Error())
	}
	roots, err := s.chainRoots(ctx)
	if err != nil {
		complete = false
		s.log.Warn("chain root read failed", "error", err.Error())
	}
	for _, b := range append(revocations, roots...) {
		switch taken, wait := s.deliver(ctx, now, b); {
		case wait > 0:
			return wait
		case !taken:
			complete = false
		}
	}
	if !complete {
		return s.retry(now, 0)
	}
	s.failures = 0
	return 0
}

// body is one request to Portal.
type body struct {
	path, what string
	raw        []byte
	count      int
}

// maxRevocationsBody bounds the documents of one request, because Portal bounds a request body (at least 2 MiB). A
// revocation carries its signer's chain, about 1.3 KB a link; a larger one than this is sent alone.
const maxRevocationsBody = 1 << 20

// revocations returns the signed revocations, at least one body: an empty set tells Portal that nothing is revoked. An
// unsigned revocation has no document that Portal can check, so it is left out (C-2).
func (s *Sender) revocations(ctx context.Context) ([]body, error) {
	recs, err := devicechain.LoadRevokedKeys(ctx, s.st.Queries())
	if err != nil {
		return nil, err
	}
	var out []body
	batch, size := []RevocationItem{}, 0
	flush := func() error {
		raw, err := json.Marshal(RevocationBody{Revocations: batch})
		out = append(out, body{path: RevocationPath, what: "revocations", raw: raw, count: len(batch)})
		batch, size = []RevocationItem{}, 0
		return err
	}
	for _, r := range recs {
		if r.Envelope == nil {
			continue
		}
		if len(batch) > 0 && size+len(r.Envelope) > maxRevocationsBody {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		batch = append(batch, RevocationItem{
			UserID: r.UserID.String(), KeyID: r.KeyID, ChainSeq: r.ChainSeq, HeadHash: r.HeadHash,
			Envelope: r.Envelope,
		})
		size += len(r.Envelope)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// chainRoots returns every user's current chain root, and no body without one: Portal refuses an empty list, and a root
// is never taken back, so there is nothing to say.
func (s *Sender) chainRoots(ctx context.Context) ([]body, error) {
	roots, err := s.st.Queries().ListCurrentChainRoots(ctx)
	if err != nil || len(roots) == 0 {
		return nil, err
	}
	items := make([]ChainRootItem, 0, len(roots))
	for _, r := range roots {
		items = append(items, ChainRootItem{
			UserID: r.UserID.String(), RootKeyID: policy.KeyIDFor(r.PublicKey), Generation: r.ChainGeneration,
		})
	}
	raw, err := json.Marshal(ChainRootsBody{ChainRoots: items})
	if err != nil {
		return nil, err
	}
	return []body{{path: ChainRootsPath, what: "chain roots", raw: raw, count: len(items)}}, nil
}

// deliver posts one body and reports whether Portal took it. A wait above 0 means that Portal takes no body now: it is
// unreachable, refuses the credential, lacks the endpoint or limits the rate.
func (s *Sender) deliver(ctx context.Context, now time.Time, b body) (taken bool, wait time.Duration) {
	resp, err := s.portal.Post(ctx, b.path, b.raw)
	if err != nil {
		s.log.Warn(b.what+" delivery failed", "error", err.Error())
		return false, s.retry(now, 0)
	}
	switch {
	case resp.Status >= 200 && resp.Status < 300:
		s.noteRefused(b.path, b.what, resp.Body)
		s.log.Info(b.what+" delivered", "count", b.count)
		return true, 0
	case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
		s.log.Error(b.what+" credential rejected by portal", "code", "credential_rejected", "status", resp.Status)
		s.gate = now.Add(pause)
		return false, pause
	case resp.Status == http.StatusNotFound || resp.Status == http.StatusNotImplemented:
		// Portal does not have the endpoint yet. The data is kept and sent again later.
		s.log.Warn("portal does not accept "+b.what+" yet", "status", resp.Status)
		s.gate = now.Add(pause)
		return false, pause
	case resp.Status == http.StatusTooManyRequests:
		return false, s.retry(now, resp.RetryAfter)
	case resp.Status == http.StatusBadRequest || resp.Status == http.StatusRequestEntityTooLarge:
		s.log.Error(b.what+" refused by portal (bug or version mismatch), retrying", "code", "invalid_request", "status", resp.Status, "count", b.count)
		return false, 0
	default:
		s.log.Warn(b.what+" delivery answered unexpectedly", "status", resp.Status)
		return false, 0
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
		apimetrics.BridgeRefused.Inc(strings.TrimPrefix(path, "/api/v1/connect-bridge/"), promtext.Label(code))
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
