package internalfeed

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// EdgeState is a complete replacement scoped to one ingress identity. Empty
// arrays withdraw previous entries. There are no policy or chain documents.
type EdgeState struct {
	// Local reconciliation deadline only. The terminal never sees a grant document.
	nextExpiry   time.Time
	Machines     []EdgeMachine     `json:"machines"`
	Routes       []EdgeRoute       `json:"routes"`
	TerminalKeys []json.RawMessage `json:"terminalKeys"`
	Changes      []json.RawMessage `json:"changes"`
}

// EdgeMachine binds the terminal's target to its owner and daemon key.
type EdgeMachine struct {
	ID        string `json:"id"`
	KeyID     string `json:"keyId"`
	Owner     string `json:"owner"`
	PublicKey string `json:"publicKey"`
}

// EdgeRoute is one current attachment, including its signed HTTP service port.
type EdgeRoute struct {
	ID        string `json:"id"`
	MachineID string `json:"machineId"`
	Service   string `json:"service"`
	Port      uint32 `json:"port"`
}

func (h *handler) edgeState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	q, err := url.ParseQuery(r.URL.RawQuery)
	kind := q.Get("kind")
	if err != nil || len(q) != 1 || len(q["kind"]) != 1 || (kind != "gateway" && kind != "web-terminal") {
		http.Error(w, "edge_invalid", http.StatusBadRequest)
		return
	}
	if !h.authenticateEdge(w, r, kind) {
		return
	}
	if kind == "web-terminal" && r.Header.Get("Accept") == EdgeStreamType {
		h.streamTerminal(w, r)
		return
	}
	state, err := h.readEdgeState(r.Context(), kind)
	if err != nil {
		http.Error(w, "edge_state_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(state)
}

func (h *handler) authenticateEdge(w http.ResponseWriter, r *http.Request, kind string) bool {
	// The listener authenticates the chain. Bind its leaf to the requested
	// Portal identity here, without accepting a key hint from the request.
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0] == nil {
		http.Error(w, "edge_denied", http.StatusForbidden)
		return false
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		http.Error(w, "edge_denied", http.StatusForbidden)
		return false
	}
	p, err := h.signer.Edge(r.Context(), kind)
	if err != nil {
		http.Error(w, "edge_state_unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !matchesEdgeKey(p, policy.KeyIDFor(pub)) {
		http.Error(w, "edge_denied", http.StatusForbidden)
		return false
	}
	return true
}

func (h *handler) readEdgeState(ctx context.Context, kind string) (EdgeState, error) {
	tx, err := h.st.Pool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return EdgeState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	var targets []edgeStateTarget
	var nextExpiry time.Time
	err = visitEdgeGrants(ctx, q, kind, func(n *neighborNode, grant string, routes []*controlv1.MeshRoute) error {
		// As in disclose, omit an unproven signer and propagate cancellation.
		// The state endpoint never sends a card or a serialized signer proof.
		if _, err := n.signerProof(ctx, h.signer); err != nil {
			return ctx.Err()
		}
		// Expiry can occur without a database write. A deadline passed
		// during signer verification schedules another read immediately.
		if end := n.grants[grant].ExpiresAt; end != nil && (nextExpiry.IsZero() || end.Before(nextExpiry)) {
			nextExpiry = end.Time
		}
		targets = append(targets, edgeStateTarget{row: &n.row, routes: routes})
		return nil
	})
	if err != nil {
		return EdgeState{}, err
	}
	now := time.Now()
	var keys []db.TerminalKey
	var changes []db.AccessChange
	if kind == "web-terminal" && len(targets) > 0 {
		keys, err = q.ListLiveTerminalKeys(ctx, pgtype.Timestamptz{Time: now, Valid: true})
		if err != nil {
			return EdgeState{}, err
		}
		changes, err = q.ListActiveAccessChanges(ctx)
		if err != nil {
			return EdgeState{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return EdgeState{}, err
	}
	out, err := projectEdgeState(kind, targets, keys, changes, now)
	out.nextExpiry = nextExpiry
	return out, err
}

type edgeStateTarget struct {
	row    *db.MeshNeighborNodesRow
	routes []*controlv1.MeshRoute
}

func projectEdgeState(kind string, targets []edgeStateTarget, keys []db.TerminalKey, changes []db.AccessChange, now time.Time) (EdgeState, error) {
	out := EdgeState{Machines: []EdgeMachine{}, Routes: []EdgeRoute{}, TerminalKeys: []json.RawMessage{}, Changes: []json.RawMessage{}}
	scope := terminalScope{machines: make(map[string]bool), users: make(map[string]bool), keys: make(map[[2]string]bool), pairs: make(map[[2]string]bool)}
	// neighborFromHead has matched the signed card, including the owner's
	// identity and key ID, to this transaction's directory row.
	for _, target := range targets {
		n := target.row
		if n == nil || n.ID == uuid.Nil || len(n.PublicKey) != ed25519.PublicKeySize {
			return EdgeState{}, errMeshView
		}
		id := n.ID.String()
		switch kind {
		case "gateway":
			for _, r := range target.routes {
				out.Routes = append(out.Routes, EdgeRoute{ID: r.RouteId, MachineID: id, Service: r.Service, Port: r.Port})
			}
		case "web-terminal":
			owner := n.OwnerUserID.String()
			if n.Kind == "LAB" {
				owner = ""
			}
			out.Machines = append(out.Machines, EdgeMachine{ID: id, KeyID: policy.KeyIDFor(n.PublicKey), Owner: owner, PublicKey: policy.EncodeBase64URL(n.PublicKey)})
			scope.machines[id] = true
		default:
			return EdgeState{}, errMeshView
		}
	}
	if kind != "web-terminal" {
		return out, nil
	}
	// SQL orders by creation time only, so concurrent registrations can tie.
	slices.SortFunc(keys, func(a, b db.TerminalKey) int { return strings.Compare(a.KeyID, b.KeyID) })
	for _, k := range keys {
		m, u := k.MachineID.String(), k.UserID.String()
		if !scope.machines[m] || k.RevokedAt.Valid || !k.ExpiresAt.Valid || !now.Before(k.ExpiresAt.Time) {
			continue
		}
		scope.users[u] = true
		scope.keys[[2]string{u, k.KeyID}] = true
		scope.pairs[[2]string{m, u}] = true
		item := TerminalKeyItem(k)
		// The edge consumes full replacements. Global feed progress must
		// not change the digest of an otherwise identical set of live keys.
		item["kind"], item["seq"] = "terminal_key", 0
		raw, err := json.Marshal(item)
		if err != nil {
			return EdgeState{}, err
		}
		out.TerminalKeys = append(out.TerminalKeys, raw)
	}
	for _, row := range changes {
		if row.ClearedAt.Valid || !scope.includes(row) {
			continue
		}
		// Keep the dispatchFeed shape without audit details, chain data
		// or signed revocation documents unrelated to browser admission.
		row.Envelope = nil
		row.Reason = ""
		row.HeadHash = pgtype.Text{}
		row.ChainSeq = pgtype.Int4{}
		raw, err := json.Marshal(accesschange.SnapshotItem(row))
		if err != nil {
			return EdgeState{}, err
		}
		out.Changes = append(out.Changes, raw)
	}
	return out, nil
}

type terminalScope struct {
	machines, users map[string]bool
	keys            map[[2]string]bool // user and key ID
	pairs           map[[2]string]bool // machine and user
}

func (s terminalScope) includes(row db.AccessChange) bool {
	m, u := row.MachineID.UUID.String(), row.UserID.UUID.String()
	switch row.Kind {
	case accesschange.KindUserDisabled, accesschange.KindAdminRemoved:
		return row.UserID.Valid && s.users[u]
	case accesschange.KindDeviceKey, accesschange.KindSessionKey:
		return row.KeyID.Valid && row.UserID.Valid && s.keys[[2]string{u, row.KeyID.String}]
	}
	if !row.MachineID.Valid || !s.machines[m] {
		return false
	}
	switch row.Kind {
	case accesschange.KindGrantRevoked, accesschange.KindGrantExpired:
		return row.GrantID.Valid && row.GrantID.UUID != uuid.Nil && (!row.UserID.Valid || s.pairs[[2]string{m, u}])
	case accesschange.KindDisableAdmins, accesschange.KindDisableSSH, accesschange.KindDisablePortalCert, accesschange.KindDisableSharedServer:
		return true
	case accesschange.KindRemoveGranteeAccount:
		user, _, ok := accesschange.GranteeOf(row.Target)
		return ok && s.pairs[[2]string{m, user}]
	}
	return false
}
