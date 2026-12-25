package internalfeed

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Policy acceptance verifies signatures before persisting a head. Discovery
// cross-checks the signed fields against the current directory, then projects
// a public card only. The daemon independently verifies the card and proof.
type neighborNode struct {
	row     db.MeshNeighborNodesRow
	address string
	pin     policy.SignerChain
	signer  []byte
	keys    []db.MeshNeighborKeysRow // the owner's current chain
	env     policy.Envelope
	card    []byte
	grants  map[string]docs.Grant
}

// The chain root counts even when it is revoked, because it only names the chain. The key that signed the newest rules
// must not be revoked (PROTOCOL.md 12.34).
func neighborFromHead(row db.MeshNeighborNodesRow, keys []db.MeshNeighborKeysRow) *neighborNode {
	env, err := policy.DecodeEnvelope(row.Envelope)
	if err != nil || len(env.Signatures) != 1 || len(row.PublicKey) != ed25519.PublicKeySize {
		return nil
	}
	proof, err := docs.ExtractCardProof(env)
	if err != nil || proof.PolicyHash != row.HeadHash || proof.Card.Machine != row.ID.String() {
		return nil
	}
	// Documents from earlier releases may name a past lease. It is ignored:
	// the machine signs its current address in its own mesh key.
	signed := proof.Card.Enrollment
	signed.LeasedAddress = netip.Addr{}
	want := docs.Enrollment{KeyID: policy.KeyIDFor(row.PublicKey), Owner: row.OwnerUserID.String(), Name: row.Name, Kind: row.Kind}
	lease, err := ipam.FromHost(row.HostNumber)
	if err != nil || signed != want {
		return nil
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	var doc docs.Policy
	if err != nil || json.Unmarshal(raw, &doc) != nil || row.Version <= 0 || doc.Version != uint64(row.Version) {
		return nil
	}
	n := &neighborNode{row: row, address: lease.IPv4.String(), env: env, keys: keys, grants: make(map[string]docs.Grant)}
	n.pin.UserID = row.OwnerUserID.String()
	for _, k := range keys {
		if k.UserID != row.OwnerUserID {
			continue
		}
		id := policy.KeyIDFor(k.PublicKey)
		if k.ChainSeq == 0 && k.Kind == "PASSKEY" {
			n.pin.RootKeyID = id
		}
		if !k.Revoked && k.Kind != "MACHINE" && id == env.Signatures[0].KeyID {
			n.signer = k.PublicKey
		}
	}
	if row.Kind == "LAB" {
		n.pin = policy.SignerChain{}
		n.signer = nil
	} else if row.Kind != "PERSONAL" || n.pin.RootKeyID == "" || len(n.signer) == 0 {
		return nil
	}
	for _, g := range doc.Grants {
		n.grants[g.ID] = g
	}
	n.card, err = jcs.Marshal(proof)
	if err != nil {
		return nil
	}
	return n
}

func connectable(g docs.Grant, source *neighborNode, now time.Time) bool {
	return (g.Ports.All || len(g.Ports.Ranges) > 0) && !now.Before(g.StartsAt.Time) && policy.GrantActive(g.ExpiresAt, now) &&
		(g.DeviceKey == "" || (source.row.Kind == "PERSONAL" && g.DeviceKey == policy.KeyIDFor(source.row.PublicKey)))
}

// Only the receiving daemon knows actual last use. It enforces idle expiry
// when issuing an invite and when evaluating each incoming packet.
func (target *neighborNode) allows(source *neighborNode, edge db.MeshNeighborEdgesRow, now time.Time) bool {
	if target == nil || source == nil || source.row.Kind != "PERSONAL" || (target.row.Kind == "PERSONAL" && target.row.OwnerUserID == source.row.OwnerUserID) || target.row.Version != edge.Version {
		return false
	}
	g, ok := target.grants[edge.GrantID.String()]
	if !ok || !connectable(g, source, now) {
		return false
	}
	switch g.Grantee.Type {
	case "user":
		return g.Grantee.ID == source.pin.UserID && g.Grantee.ChainRootKeyID == source.pin.RootKeyID
	case "role":
		role, err := uuid.Parse(g.Grantee.ID)
		return err == nil && slices.Contains(source.row.RoleIds, role)
	default:
		return false
	}
}

func loadNeighborNodes(ctx context.Context, q *db.Queries, origin uuid.UUID, edges []db.MeshNeighborEdgesRow, groups []db.MeshGroupPeersRow) (map[uuid.UUID]*neighborNode, error) {
	ids := map[uuid.UUID]bool{origin: true}
	machines := []uuid.UUID{origin}
	add := func(id uuid.UUID) {
		if !ids[id] {
			ids[id] = true
			machines = append(machines, id)
		}
	}
	for _, e := range edges {
		add(e.SourceID)
		add(e.TargetID)
	}
	for _, g := range groups {
		for _, id := range g.PeerIds {
			add(id)
		}
	}
	return nodesByID(ctx, q, machines)
}

func nodesByID(ctx context.Context, q *db.Queries, machines []uuid.UUID) (map[uuid.UUID]*neighborNode, error) {
	var users []uuid.UUID
	rows, err := q.MeshNeighborNodes(ctx, machines)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Kind == "PERSONAL" {
			users = append(users, row.OwnerUserID)
		}
	}
	keys, err := q.MeshNeighborKeys(ctx, users)
	if err != nil {
		return nil, err
	}
	byUser := make(map[uuid.UUID][]db.MeshNeighborKeysRow)
	for _, k := range keys {
		byUser[k.UserID] = append(byUser[k.UserID], k)
	}
	nodes := make(map[uuid.UUID]*neighborNode)
	for _, row := range rows {
		nodes[row.ID] = neighborFromHead(row, byUser[row.OwnerUserID])
	}
	return nodes, nil
}

func (n *neighborNode) signerProof(ctx context.Context, client *meshsigner.Client) (meshsigner.Proof, error) {
	if n.row.Kind == "LAB" && n.row.Version > 0 {
		return client.LabProof(ctx, n.row.ID.String(), uint64(n.row.Version), n.row.HeadHash)
	}
	return client.Proof(ctx, n.pin, n.env, n.fullChain())
}

// fullChain is the owner's chain when one of its keys is revoked, else nil: the proof stored with the rules is then enough.
func (n *neighborNode) fullChain() []policy.Envelope {
	if !slices.ContainsFunc(n.keys, func(k db.MeshNeighborKeysRow) bool { return k.Revoked }) {
		return nil
	}
	links := make([]policy.Envelope, 0, len(n.keys))
	for _, k := range n.keys {
		link, err := policy.DecodeEnvelope(k.LinkEnvelope)
		if err != nil {
			return nil
		}
		links = append(links, link)
	}
	return links
}

func (n *neighborNode) disclose(ctx context.Context, client *meshsigner.Client, grant string, dial bool) (*controlv1.MeshNeighbor, error) {
	p, err := n.signerProof(ctx, client)
	if err != nil {
		return nil, ctx.Err()
	}
	proof, err := jcs.Marshal(p)
	if err != nil {
		return nil, err
	}
	return &controlv1.MeshNeighbor{
		CardProof: n.card, PublicKey: n.row.PublicKey,
		SignerProof: proof, SignerPublicKey: n.signer, RootKeyId: n.pin.RootKeyID,
		GrantId: grant, Dial: dial, Address: n.address,
	}, nil
}

type meshDiscovery struct {
	neighbors []*controlv1.MeshNeighbor
	pairs     []*controlv1.MeshGroupPair
	selected  map[uuid.UUID]*controlv1.MeshNeighbor
}

// Both endpoints see the same ordering by target, source and grant. Take the
// first eligible direction per pair, even when both users shared their hosts.
func meshNeighbors(ctx context.Context, q *db.Queries, client *meshsigner.Client, origin uuid.UUID) (meshDiscovery, error) {
	var out meshDiscovery
	if client == nil {
		return out, nil
	}
	edges, err := q.MeshNeighborEdges(ctx, origin)
	if err != nil {
		return out, err
	}
	groups, err := q.MeshGroupPeers(ctx, origin)
	if err != nil || len(edges)+len(groups) == 0 {
		return out, err
	}
	nodes, err := loadNeighborNodes(ctx, q, origin, edges, groups)
	if err != nil || nodes[origin] == nil {
		return out, err
	}
	// A recipient whose own signer no longer has a Portal binding must not
	// discover other owners' machines, even if its old SQL index is intact.
	self := nodes[origin]
	if _, err := self.signerProof(ctx, client); err != nil {
		return out, ctx.Err()
	}
	out.selected = make(map[uuid.UUID]*controlv1.MeshNeighbor)
	for _, e := range edges {
		dial := e.SourceID == origin
		peer := e.SourceID
		if dial {
			peer = e.TargetID
		} else if e.TargetID != origin {
			continue
		}
		if !nodes[e.TargetID].allows(nodes[e.SourceID], e, time.Now()) {
			continue
		}
		if previous := out.selected[peer]; previous != nil {
			if previous.Dial != dial {
				previous.Reciprocal = true
			}
			continue
		}
		card, err := nodes[peer].disclose(ctx, client, e.GrantID.String(), dial)
		if err != nil {
			return meshDiscovery{}, err
		}
		if card == nil {
			continue
		}
		out.selected[peer] = card
		out.neighbors = append(out.neighbors, card)
	}
	for _, group := range groups {
		out.addGroup(ctx, client, self, nodes, group, time.Now())
	}
	return out, ctx.Err()
}
