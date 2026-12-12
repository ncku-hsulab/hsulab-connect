package meshsigner

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const GroupApprovalPath = "/api/v1/connect-bridge/mesh-group-approval"

// GroupDocument is private to the management API. Only a projected pair
// and the Portal receipt may cross a relay connection.
type GroupDocument struct {
	Group    docs.Group      `json:"group"`
	Salts    docs.GroupSalts `json:"salts"`
	Envelope policy.Envelope `json:"envelope"`
}
type groupRef struct {
	GroupID   string `json:"groupId"`
	Version   uint64 `json:"version"`
	GroupHash string `json:"groupHash"`
}
type groupApproval struct {
	request
	Commitment docs.GroupCommitment `json:"commitment"`
	Signature  policy.Signature     `json:"signature"`
}
type groupRequest struct {
	groupRef
	Approval *groupApproval `json:"approval,omitempty"`
}

func (r groupRequest) key() cacheKey {
	return cacheKey{path: GroupApprovalPath, ref: versionRef{r.GroupID, r.Version, r.GroupHash}}
}

func (r groupRequest) accept(p Proof, now time.Time) bool {
	var b struct {
		groupRef
		subject
		validity
		PublicKey string `json:"publicKey"`
	}
	if json.Unmarshal([]byte(p.Body), &b) != nil {
		return false
	}
	pub, err := policy.DecodeBase64URL(b.PublicKey)
	return err == nil && len(pub) > 0 && policy.KeyIDFor(pub) == b.KeyID && b.Type == "hsulab.mesh-group-approval/1" && b.groupRef == r.groupRef && (r.Approval == nil || b.subject == r.Approval.subject) && b.UserID != "" && b.RootKeyID != "" && p.valid(b, b.validity, now)
}

func (c *Client) ApproveGroup(ctx context.Context, pin policy.SignerChain, d GroupDocument) error {
	if c == nil || c.bridge == nil || c.bridge.HTTP == nil || c.bridge.Token == "" || len(d.Envelope.Signatures) != 1 {
		return errUnavailable
	}
	who, ok := selectSigner(pin, d.Envelope)
	var commitment docs.GroupCommitment
	payload, err := policy.DecodeBase64URL(d.Envelope.Payload)
	if !ok || err != nil || json.Unmarshal(payload, &commitment) != nil {
		return errUnavailable
	}
	raw, err := jcs.Marshal(commitment)
	if err != nil || policy.EncodeBase64URL(raw) != d.Envelope.Payload {
		return errUnavailable
	}
	r := groupRequest{groupRef{d.Group.GroupID, d.Group.Version, policy.HashBase64URL(raw)}, &groupApproval{who, commitment, d.Envelope.Signatures[0]}}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if p, _ := c.fetch(ctx, r); p.Kid == "" {
		return errUnavailable
	}
	return nil
}

func (c *Client) GroupProof(ctx context.Context, id string, head docs.Head) (Proof, error) {
	return c.cached(ctx, groupRequest{groupRef: groupRef{id, head.Version, head.Hash}})
}
