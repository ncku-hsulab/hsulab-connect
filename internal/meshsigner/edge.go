package meshsigner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const EdgePath = "/api/v1/connect-bridge/mesh-edge"

type edgeRequest struct {
	Kind string `json:"kind"`
}

func (r edgeRequest) key() cacheKey { return cacheKey{path: EdgePath, kind: r.Kind} }

func (r edgeRequest) accept(p Proof, now time.Time) bool {
	var body struct {
		validity
		Kind      string `json:"kind"`
		PublicKey string `json:"publicKey"`
	}
	if json.Unmarshal([]byte(p.Body), &body) != nil || body.Type != "hsulab.mesh-edge/1" || body.Kind != r.Kind {
		return false
	}
	key, err := policy.DecodeBase64URL(body.PublicKey)
	return err == nil && len(key) == ed25519.PublicKeySize && [32]byte(key) != [32]byte{} && policy.EncodeBase64URL(key) == body.PublicKey &&
		p.valid(body, body.validity, now)
}

// Edge asks Portal for the public identity of the requested ingress service.
// No caller-supplied key, address or policy is sent to the bridge.
func (c *Client) Edge(ctx context.Context, kind string) (Proof, error) {
	if kind != "gateway" && kind != "web-terminal" {
		return Proof{}, errUnavailable
	}
	return c.cached(ctx, edgeRequest{Kind: kind})
}
