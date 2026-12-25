package internalfeed

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// MeshOwnerView returns previously verified policies in increasing version
// order. Never inherit an edge from a sibling or an earlier version. The
// daemon checks the signed policy again, including its target-local idle data.
// keys is the owner's current chain: rules signed by a revoked key open no edge.
func meshEdges(ctx context.Context, client *meshsigner.Client, origin uuid.UUID, rows []db.MeshOwnerViewRow, keys []db.UserDeviceKey) []*controlv1.MeshEdge {
	for i := len(rows) - 1; i >= 0; i-- {
		row := rows[i]
		if row.ID != origin {
			continue
		}
		env, err := policy.DecodeEnvelope(row.Envelope)
		if err != nil || (row.Kind == "PERSONAL" && !signedByLiveKey(env, keys)) {
			return nil
		}
		proof, err := docs.ExtractCardProof(env)
		if err != nil || proof.Card.Machine != origin.String() || proof.Card.Enrollment.KeyID != policy.KeyIDFor(row.PublicKey) {
			return nil
		}
		raw, err := policy.DecodeBase64URL(env.Payload)
		var doc docs.Policy
		if err != nil || json.Unmarshal(raw, &doc) != nil || row.Version <= 0 || doc.Version != uint64(row.Version) {
			return nil
		}
		return edgeProofs(ctx, client, doc.Grants)
	}
	return nil
}

func signedByLiveKey(env policy.Envelope, keys []db.UserDeviceKey) bool {
	return len(env.Signatures) == 1 && slices.ContainsFunc(keys, func(k db.UserDeviceKey) bool {
		return !k.RevokedAt.Valid && k.Kind != "MACHINE" && policy.KeyIDFor(k.PublicKey) == env.Signatures[0].KeyID
	})
}

func edgeProofs(ctx context.Context, client *meshsigner.Client, grants []docs.Grant) []*controlv1.MeshEdge {
	enabled := make(map[string]bool)
	now := time.Now()
	for _, g := range grants {
		if g.DeviceKey != "" || now.Before(g.StartsAt.Time) || !policy.GrantActive(g.ExpiresAt, now) || (!g.Ports.All && len(g.Ports.Ranges) == 0) {
			continue
		}
		enabled[g.Grantee.Type] = true
	}
	// Fetch independently, retaining a deterministic order for relay digests.
	kinds := [...]string{"gateway", "web-terminal"}
	edges := make([]*controlv1.MeshEdge, len(kinds))
	var wg sync.WaitGroup
	for i, kind := range kinds {
		if !enabled[kind] {
			continue
		}
		wg.Go(func() {
			p, err := client.Edge(ctx, kind)
			if err != nil {
				return
			}
			raw, err := jcs.Marshal(p)
			if err == nil {
				edges[i] = &controlv1.MeshEdge{Kind: kind, SignerProof: raw}
			}
		})
	}
	wg.Wait()
	return slices.DeleteFunc(edges, func(e *controlv1.MeshEdge) bool { return e == nil })
}
