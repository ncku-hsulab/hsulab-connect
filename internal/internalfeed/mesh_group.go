package internalfeed

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The index only identifies candidates. Both machines must grant this group
// connectivity. Actual idle expiry is enforced on the receiving machine.
func (target *neighborNode) groupGrant(source *neighborNode, group string, now time.Time) string {
	if target == nil || source == nil || source.row.ID == target.row.ID {
		return ""
	}
	var selected string
	for _, g := range target.grants {
		if g.Grantee.Type != "group" || g.Grantee.ID != group || !connectable(g, source, now) {
			continue
		}
		if selected == "" || g.ID < selected {
			selected = g.ID
		}
	}
	return selected
}

// Inputs are authenticated at upload. Recheck their relationship here so an
// out-of-date projection can never disclose an unrelated group or machine.
func (d *meshDiscovery) addGroup(ctx context.Context, client *meshsigner.Client, self *neighborNode, nodes map[uuid.UUID]*neighborNode, row db.MeshGroupPeersRow, now time.Time) {
	var doc meshsigner.GroupDocument
	group := row.GroupID.String()
	if row.Version <= 0 || json.Unmarshal(row.Document, &doc) != nil || doc.Group.GroupID != group || doc.Group.Version != uint64(row.Version) {
		return
	}
	payload, err := policy.DecodeBase64URL(doc.Envelope.Payload)
	if err != nil || policy.HashBase64URL(payload) != row.HeadHash {
		return
	}
	origin := self.row.ID.String()
	var approval []byte
	for _, id := range row.PeerIds {
		if ctx.Err() != nil {
			return
		}
		peer := nodes[id]
		incoming := self.groupGrant(peer, group, now)
		outgoing := peer.groupGrant(self, group, now)
		if incoming == "" || outgoing == "" {
			continue
		}
		pair, err := docs.ExtractPairProof(doc.Group, doc.Salts, doc.Envelope, origin, id.String())
		if err != nil {
			continue
		}
		raw, err := jcs.Marshal(pair)
		if err != nil {
			continue
		}
		if approval == nil {
			proof, err := client.GroupProof(ctx, group, docs.Head{Version: doc.Group.Version, Hash: row.HeadHash})
			if err != nil {
				return
			}
			approval, err = jcs.Marshal(proof)
			if err != nil {
				return
			}
		}
		if prior := d.selected[id]; prior != nil {
			// A person or role grant wins the dial direction. Another group
			// never changes a transport already selected for this pair.
			prior.Reciprocal = true
		} else if self.row.Kind != "PERSONAL" || peer.row.Kind != "PERSONAL" || self.row.OwnerUserID != peer.row.OwnerUserID {
			dial := origin < id.String()
			grant := incoming
			if dial {
				grant = outgoing
			}
			card, err := peer.disclose(ctx, client, grant, dial)
			if err != nil || card == nil {
				continue
			}
			card.Reciprocal = true
			d.selected[id] = card
			d.neighbors = append(d.neighbors, card)
		}
		d.pairs = append(d.pairs, &controlv1.MeshGroupPair{PairProof: raw, Approval: approval})
	}
}
