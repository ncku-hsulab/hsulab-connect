// Package internalfeed serves the connect-api side of the Connect ↔ relay internal API
// (PROTOCOL.md section 7, frozen as v1 by decision Q13). It is reachable only on the internal
// listener, protected by mTLS and a NetworkPolicy.
//
//	GET  /internal/feed?after=seq   JSON lines, one feed item per line, in seq order
//	POST /internal/presence         batched presence transitions from the relay
//	POST /internal/audit            batched audit events from the relay
//	GET  /internal/directory-proof  last verified Portal snapshot envelope and P2 key set (12.1a)
//	GET  /internal/mesh-view        one signed machine-scoped directory after replay
//	GET  /internal/mesh-edge-view   authorized destinations of one authenticated ingress
//	GET  /internal/access-views     the AccessViews of the owners named by ?owner= (12.17)
//	GET  /internal/policy-versions  the policy versions of ?machine= after ?after=, for a machine that was offline
package internalfeed

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Limits on internal batches.
const (
	MaxPresenceBatch = 1000
	MaxAuditBatch    = 1000
	feedBatch        = 200
	// feedPoll is the read interval while the wake listener is down (store.Listening is false).
	feedPoll = 500 * time.Millisecond
	// feedFallback is the safety read while notifications arrive: a new row wakes the stream at once.
	feedFallback = 30 * time.Second
	feedMaxAge   = 25 * time.Minute
)

// Handler returns the internal mux.
func Handler(st *store.Store, log *slog.Logger) http.Handler {
	return WithMeshSigner(st, log, nil)
}

// WithMeshSigner adds selectively disclosed peer cards on the authenticated API.
func WithMeshSigner(st *store.Store, log *slog.Logger, signer *meshsigner.Client) http.Handler {
	h := &handler{signer: signer, st: st, log: log, views: &accessview.Cache{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/feed", h.feed)
	mux.HandleFunc("POST /internal/presence", h.presence)
	mux.HandleFunc("POST /internal/audit", h.audit)
	mux.HandleFunc("GET /internal/snapshot", h.snapshot)
	mux.HandleFunc("POST /internal/reports", h.reports)
	mux.HandleFunc("GET /internal/directory-proof", h.directoryProof)
	mux.HandleFunc("GET /internal/access-views", h.accessViews)
	mux.HandleFunc("GET /internal/policy-versions", h.policyVersions)
	mux.HandleFunc("GET /internal/mesh-view", h.meshView)
	mux.HandleFunc("GET /internal/mesh-edge-view", h.meshEdgeView)
	return apimetrics.Middleware(mux, true)
}

type handler struct {
	signer *meshsigner.Client
	st     *store.Store
	log    *slog.Logger
	views  *accessview.Cache
}

// MaxAccessViewOwners bounds the owners of one GET /internal/access-views.
const MaxAccessViewOwners = 1000

// accessViews answers GET /internal/access-views?owner=<uuid>&owner=...: each owner's AccessView, computed on read and
// cached under the inputs version (PROTOCOL.md 12.17). The answer is {"views": [{ownerUserId, version, entries}]}.
func (h *handler) accessViews(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query()["owner"]
	if len(raw) == 0 || len(raw) > MaxAccessViewOwners {
		http.Error(w, "owner_count", http.StatusBadRequest)
		return
	}
	owners := make([]uuid.UUID, 0, len(raw))
	for _, s := range raw {
		id, err := uuid.Parse(s)
		if err != nil {
			http.Error(w, "owner_invalid", http.StatusBadRequest)
			return
		}
		owners = append(owners, id)
	}
	views, err := h.views.Views(r.Context(), h.st, owners)
	if err != nil {
		h.log.Error("access views failed", "error", err.Error())
		http.Error(w, "access_views_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"views": views})
}

// FeedLine is one JSON line of the feed. Payload fields are merged at the top level.
func feedLine(item db.FeedItem) (map[string]any, error) {
	line := map[string]any{}
	if len(item.Payload) > 0 {
		if err := json.Unmarshal(item.Payload, &line); err != nil {
			return nil, err
		}
	}
	line["seq"] = item.Seq
	line["kind"] = item.Kind
	if item.MachineID.Valid {
		line["machineId"] = item.MachineID.UUID.String()
	}
	return line, nil
}

// feed streams items with seq greater than after. The stream ends when the client disconnects or
// after feedMaxAge, so that the relay reconnects and resumes from its last seq.
func (h *handler) feed(w http.ResponseWriter, r *http.Request) {
	after := int64(0)
	var err error
	if raw := r.URL.Query().Get("after"); raw != "" {
		after, err = strconv.ParseInt(raw, 10, 64)
	}
	if err != nil || after < 0 {
		http.Error(w, "after must be a non-negative integer", http.StatusBadRequest)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	apimetrics.FeedStreams.Add(1)
	defer apimetrics.FeedStreams.Add(-1)

	deadline := time.Now().Add(feedMaxAge)
	timer := time.NewTimer(feedPoll)
	defer timer.Stop()
	enc := json.NewEncoder(w)
	for {
		// Taken before the read: a commit or notification that lands after the read closes them, so the wait
		// below returns. A new feed row notifies every replica (trigger connect_wake_feed); while that listener is
		// down, this process's own commits and the short poll stand in for it.
		listening := h.st.Listening()
		woken := h.st.Wake(store.TopicFeed)
		var committed <-chan struct{}
		if !listening {
			committed = h.st.Changed()
		}
		items, err := h.st.Queries().ListFeedItemsAfter(r.Context(), db.ListFeedItemsAfterParams{AfterSeq: after, MaxRows: feedBatch})
		if err != nil {
			if r.Context().Err() == nil {
				h.log.Warn("feed read failed", "error", err.Error())
			}
			return
		}
		for _, item := range items {
			line, err := feedLine(item)
			if err != nil {
				h.log.Error("feed item is not valid JSON", "seq", item.Seq)
				return
			}
			if err := enc.Encode(line); err != nil {
				return
			}
			after = item.Seq
		}
		if len(items) > 0 {
			flusher.Flush()
		}
		if time.Now().After(deadline) {
			return
		}
		wait := feedPoll
		if listening {
			wait = feedFallback
		}
		timer.Reset(wait)
		select {
		case <-r.Context().Done():
			return
		case <-woken:
		case <-committed:
		case <-timer.C:
		}
	}
}

type presenceItem struct {
	MachineID string   `json:"machineId"`
	Online    bool     `json:"online"`
	Transport string   `json:"transport"`
	Addrs     []string `json:"addrs"`
	At        string   `json:"at"`
}

// presence writes only real transitions (the query is IS DISTINCT FROM).
func (h *handler) presence(w http.ResponseWriter, r *http.Request) {
	items, err := decodeList[presenceItem](r, MaxPresenceBatch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	q := h.st.Queries()
	// Any presence batch proves the relay is up; the dashboard reads this as relayHealthy.
	if err := q.UpsertRelayHeartbeat(r.Context()); err != nil {
		http.Error(w, "heartbeat write failed", http.StatusInternalServerError)
		return
	}
	for _, it := range items {
		id, err := uuid.Parse(it.MachineID)
		if err != nil {
			continue
		}
		transport := pgtype.Text{}
		switch it.Transport {
		case "quic", "tcp", "ws", "ws-tunnel":
			transport = pgtype.Text{String: it.Transport, Valid: true}
		}
		if _, err := q.SetMachineOnlineState(r.Context(), db.SetMachineOnlineStateParams{Online: it.Online, Transport: transport, ID: id}); err != nil {
			http.Error(w, "presence write failed", http.StatusInternalServerError)
			return
		}
		// The daemon's addresses are the direct candidates of its services. A change is written once and
		// reported to Portal as machine.addresses_changed (P5), in the same transaction.
		if it.Online && len(it.Addrs) > 0 {
			if err := h.storeAddresses(r.Context(), id, it.Addrs); err != nil {
				http.Error(w, "address write failed", http.StatusInternalServerError)
				return
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type auditItem struct {
	At        string  `json:"at"`
	MachineID string  `json:"machineId"`
	UserID    *string `json:"userId"`
	GrantID   *string `json:"grantId"`
	Action    string  `json:"action"`
	Transport string  `json:"transport"`
	// Browser streams and refusals (PROTOCOL.md 12.8): the terminal key ID, the relay's session ID, the client address,
	// the refusal code and, for an aggregated refusal, how many it stands for. Empty fields are left out of the detail.
	KeyID     string `json:"keyId"`
	SessionID string `json:"sessionId"`
	SourceIP  string `json:"sourceIp"`
	Reason    string `json:"reason"`
	Count     uint64 `json:"count"`
}

// audit stores session open, close and route attach events. Keys and payloads are never accepted.
func (h *handler) audit(w http.ResponseWriter, r *http.Request) {
	items, err := decodeList[auditItem](r, MaxAuditBatch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.writeAudit(w, r, items)
}

func (h *handler) writeAudit(w http.ResponseWriter, r *http.Request, items []auditItem) {
	q := h.st.Queries()
	for _, it := range items {
		if it.Action == "" || len(it.Action) > 64 {
			http.Error(w, "action is required (max 64 characters)", http.StatusUnprocessableEntity)
			return
		}
		arg := db.InsertAuditEventParams{Action: it.Action}
		if mid, err := uuid.Parse(it.MachineID); err == nil {
			arg.MachineID = uuid.NullUUID{UUID: mid, Valid: true}
		}
		if it.UserID != nil {
			if uid, err := uuid.Parse(*it.UserID); err == nil {
				arg.ActorUserID = uuid.NullUUID{UUID: uid, Valid: true}
			}
		}
		detail := map[string]any{"transport": it.Transport, "at": it.At}
		if it.GrantID != nil {
			detail["grantId"] = *it.GrantID
		}
		for k, v := range map[string]string{"keyId": it.KeyID, "sessionId": it.SessionID, "sourceIp": it.SourceIP, "reason": it.Reason} {
			if v != "" {
				detail[k] = v
			}
		}
		if it.Count > 0 {
			detail["count"] = it.Count
		}
		raw, _ := json.Marshal(detail)
		arg.Detail = raw
		if err := q.InsertAuditEvent(r.Context(), arg); err != nil {
			http.Error(w, "audit write failed", http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// decodeList reads a JSON array of at most max items.
func decodeList[T any](r *http.Request, max int) ([]T, error) {
	var out []T
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	if err := dec.Decode(&out); err != nil {
		return nil, errors.New("body must be a JSON array")
	}
	if len(out) > max {
		return nil, errors.New("batch too large")
	}
	return out, nil
}

// storeAddresses records the usable IP addresses of a machine from presence and queues the P5 event when they
// changed. Ports and unusable addresses are dropped; the service port is added when the event is built.
func (h *handler) storeAddresses(ctx context.Context, id uuid.UUID, raw []string) error {
	var addrs []string
	seen := map[string]bool{}
	for _, a := range raw {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			ap, perr := netip.ParseAddrPort(a)
			if perr != nil {
				continue
			}
			ip = ap.Addr()
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		addrs = append(addrs, ip.String())
		if len(addrs) == maxMachineAddresses {
			break
		}
	}
	return h.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.SetMachineAddresses(ctx, db.SetMachineAddressesParams{ID: id, Addresses: addrs})
		if err != nil || n == 0 {
			return err
		}
		return machineevents.EnqueueAddressesChanged(ctx, q, id)
	})
}

// maxMachineAddresses bounds the addresses kept for a machine.
const maxMachineAddresses = 16
