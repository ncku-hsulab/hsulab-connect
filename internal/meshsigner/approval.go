package meshsigner

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const ApprovalPath = "/api/v1/connect-bridge/mesh-approval"

type approval struct {
	request
	Commitment docs.Commitment  `json:"commitment"`
	Signature  policy.Signature `json:"signature"`
}
type versionRef struct {
	MachineID  string `json:"machineId"`
	Version    uint64 `json:"version"`
	PolicyHash string `json:"policyHash"`
}
type approvalRequest struct {
	versionRef
	Approval *approval `json:"approval,omitempty"`
}
type approvalBody struct {
	PublicKey string `json:"publicKey"`
	validity
	versionRef
	subject
}

func (r approvalRequest) key() cacheKey { return cacheKey{path: ApprovalPath, ref: r.versionRef} }
func (r approvalRequest) accept(p Proof, now time.Time) bool {
	var b approvalBody
	if json.Unmarshal([]byte(p.Body), &b) != nil {
		return false
	}
	pub, err := policy.DecodeBase64URL(b.PublicKey)
	return err == nil && len(pub) > 0 && policy.KeyIDFor(pub) == b.KeyID && b.Type == "hsulab.mesh-approval/1" && b.versionRef == r.versionRef &&
		(r.Approval == nil || b.subject == r.Approval.subject) && b.UserID != "" && b.KeyID != "" && b.RootKeyID != "" && p.valid(b, b.validity, now)
}

// ApproveLab runs only after signature, lease, grant and head validation.
// Every write must reach Portal for a live administrator check, even on retry.
func (c *Client) ApproveLab(ctx context.Context, pin policy.SignerChain, env policy.Envelope, doc docs.Policy) error {
	if c == nil || c.bridge == nil || c.bridge.HTTP == nil || c.bridge.Token == "" || len(env.Signatures) != 1 || doc.Enrollment == nil || doc.Enrollment.Kind != "LAB" {
		return errUnavailable
	}
	req, ok := selectSigner(pin, env)
	commitment, err := docs.CommitmentFor(doc)
	if !ok || err != nil {
		return errUnavailable
	}
	input := approvalRequest{versionRef: versionRef{doc.Machine, doc.Version, commitment.PolicyHash}, Approval: &approval{req, commitment, env.Signatures[0]}}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	p, _ := c.fetch(ctx, input)
	if p.Kid == "" {
		return errUnavailable
	}
	return nil
}

// LabProof renews only a recorded hash. No chain or live admin role is needed.
func (c *Client) LabProof(ctx context.Context, machine string, version uint64, hash string) (Proof, error) {
	return c.cached(ctx, approvalRequest{versionRef: versionRef{machine, version, hash}})
}
