package internalfeed

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// NetworkHead is an in-process input to the control plane map. It is never
// serialized. It contains only heads matching the current directory and lease.
type NetworkHead struct {
	Address   string
	DeviceKey string
	Root      string
	Roles     []uuid.UUID
	Grants    []docs.Grant
}

// NetworkHeads uses the discovery checks for current enrollment, signer,
// ingress reductions and published service attachments. It does not request
// a per-device proof from Portal. The map is never a connection credential.
func NetworkHeads(ctx context.Context, q *db.Queries, ids []uuid.UUID, now time.Time) (map[uuid.UUID]NetworkHead, error) {
	nodes, err := nodesByID(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]NetworkHead, len(nodes))
	for id, n := range nodes {
		if n == nil {
			continue
		}
		lease, err := ipam.FromHost(n.row.HostNumber)
		if err != nil {
			return nil, err
		}
		head := NetworkHead{Address: lease.IPv4.String(), DeviceKey: policy.KeyIDFor(n.row.PublicKey), Root: n.pin.RootKeyID, Roles: n.row.RoleIds}
		for _, g := range n.grants {
			if g.Grantee.Type == "gateway" || g.Grantee.Type == "web-terminal" || now.Before(g.StartsAt.Time) || !policy.GrantActive(g.ExpiresAt, now) {
				continue
			}
			head.Grants = append(head.Grants, g)
		}
		slices.SortFunc(head.Grants, func(a, b docs.Grant) int { return strings.Compare(a.ID, b.ID) })
		out[id] = head
	}
	for _, kind := range []string{"gateway", "web-terminal"} {
		targets, err := edgeTargets(ctx, q, kind)
		if err != nil {
			return nil, err
		}
		for _, t := range targets {
			n := nodes[t.id]
			grant, routes := t.authorized(n, kind, now)
			if grant == "" {
				continue
			}
			g := n.grants[grant]
			if kind == "gateway" {
				attached := make(map[uint32]bool)
				for _, r := range routes {
					attached[r.GetPort()] = true
				}
				g.Ports.Ranges = slices.DeleteFunc(slices.Clone(g.Ports.Ranges), func(r docs.Range) bool { return !attached[uint32(r.From)] })
			}
			head := out[t.id]
			head.Grants = append(head.Grants, g)
			out[t.id] = head
		}
	}
	return out, nil
}
