package internalfeed

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The mTLS relay derives key from the authenticated ingress connection.
// Portal, not the caller, chooses which public key represents each kind.
func (h *handler) meshEdgeView(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := url.ParseQuery(r.URL.RawQuery)
	kind, key := q.Get("kind"), q.Get("key")
	if err != nil || len(q) != 2 || len(q["kind"]) != 1 || len(q["key"]) != 1 || key == "" || (kind != "gateway" && kind != "web-terminal") {
		http.Error(w, "edge_invalid", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	p, err := h.signer.Edge(ctx, kind)
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	if !matchesEdgeKey(p, key) {
		http.Error(w, "edge_denied", http.StatusForbidden)
		return
	}
	neighbors, err := edgeNeighbors(ctx, h.st.Queries(), h.signer, kind)
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	body, err := marshalMeshView(uuid.Nil, nil, neighbors, nil)
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // #nosec G705 -- Binary protobuf with nosniff. No query string is reflected.
}

// Client.Edge has validated the kind, public key, format and validity window.
func matchesEdgeKey(p meshsigner.Proof, key string) bool {
	var body struct {
		PublicKey string `json:"publicKey"`
	}
	if json.Unmarshal([]byte(p.Body), &body) != nil {
		return false
	}
	raw, err := policy.DecodeBase64URL(body.PublicKey)
	return err == nil && policy.KeyIDFor(raw) == key
}

type edgeTarget struct {
	id      uuid.UUID
	version int64
	routes  []db.MeshGatewayRoutesRow
}

func edgeTargets(ctx context.Context, q *db.Queries, kind string) ([]edgeTarget, error) {
	var out []edgeTarget
	switch kind {
	case "gateway":
		rows, err := q.MeshGatewayRoutes(ctx)
		if err != nil {
			return nil, err
		}
		// Sorted by machine and route ID for stable view digests.
		for _, row := range rows {
			if len(out) == 0 || out[len(out)-1].id != row.MachineID {
				out = append(out, edgeTarget{id: row.MachineID, version: row.Version})
			}
			t := &out[len(out)-1]
			t.routes = append(t.routes, row)
		}
	case "web-terminal":
		rows, err := q.MeshTerminalHeads(ctx)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			out = append(out, edgeTarget{id: row.MachineID, version: row.Version})
		}
	default:
		return nil, errMeshView
	}
	return out, nil
}

func edgeNeighbors(ctx context.Context, q *db.Queries, client *meshsigner.Client, kind string) ([]*controlv1.MeshNeighbor, error) {
	var out []*controlv1.MeshNeighbor
	err := visitEdgeGrants(ctx, q, kind, func(n *neighborNode, grant string, routes []*controlv1.MeshRoute) error {
		card, err := n.disclose(ctx, client, grant, true)
		if err != nil {
			return err
		}
		if card != nil {
			card.MachineId = n.row.ID.String()
			card.Routes = routes
			out = append(out, card)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Both projections check the live directory, head, grant and route scope.
// The visitor must also require a current signer proof before disclosure.
func visitEdgeGrants(ctx context.Context, q *db.Queries, kind string, visit func(*neighborNode, string, []*controlv1.MeshRoute) error) error {
	targets, err := edgeTargets(ctx, q, kind)
	if err != nil || len(targets) == 0 {
		return err
	}
	ids := make([]uuid.UUID, len(targets))
	for i, t := range targets {
		ids[i] = t.id
	}
	nodes, err := nodesByID(ctx, q, ids)
	if err != nil {
		return err
	}
	for _, t := range targets {
		n := nodes[t.id]
		grant, routes := t.authorized(n, kind, time.Now())
		if grant == "" {
			continue
		}
		if err := visit(n, grant, routes); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Upload permits a single scoped grant per kind. Idle expiry is enforced by
// the target, which alone knows when the peer last used the authorization.
func (t edgeTarget) authorized(n *neighborNode, kind string, now time.Time) (string, []*controlv1.MeshRoute) {
	if n == nil || n.row.ID != t.id || n.row.Version != t.version {
		return "", nil
	}
	var g docs.Grant
	for _, candidate := range n.grants {
		if candidate.Grantee.Type != kind {
			continue
		}
		if g.ID != "" || candidate.ID == "" {
			return "", nil
		}
		g = candidate
	}
	if g.ID == "" || g.Grantee != (docs.Grantee{Type: kind}) || g.DeviceKey != "" || g.Ports.All || now.Before(g.StartsAt.Time) || !policy.GrantActive(g.ExpiresAt, now) {
		return "", nil
	}
	switch kind {
	case "web-terminal":
		ssh := docs.Range{Proto: "TCP", From: clientstream.SSHPort, To: clientstream.SSHPort}
		if len(g.Ports.Ranges) == 1 && g.Ports.Ranges[0] == ssh && len(g.SSHAccounts) > 0 && !slices.ContainsFunc(g.SSHAccounts, func(a string) bool { return !policy.ValidAccount(a) }) {
			return g.ID, nil
		}
	case "gateway":
		if len(g.SSHAccounts) != 0 {
			return "", nil
		}
		var routes []*controlv1.MeshRoute
		for _, r := range t.routes {
			if r.MachineID != t.id || r.Version != t.version || r.RouteID == uuid.Nil || r.Service == "" || r.Port <= 0 || r.Port > math.MaxUint16 || r.Port == clientstream.SSHPort {
				continue
			}
			port := uint16(r.Port)
			if slices.Contains(g.Ports.Ranges, docs.Range{Proto: "TCP", From: port, To: port}) {
				routes = append(routes, &controlv1.MeshRoute{RouteId: r.RouteID.String(), Service: r.Service, Port: uint32(port)})
			}
		}
		if len(routes) > 0 {
			return g.ID, routes
		}
	}
	return "", nil
}
