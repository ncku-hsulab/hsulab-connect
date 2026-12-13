package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// The API authenticates the transport key against Portal's registered key.
// An edge is neither a machine nor a user. It cannot publish presence, send
// reports or receive policies. Only the specified MESH pairs may be opened.
type edgeScope struct {
	view   *controlv1.MeshView
	digest [sha256.Size]byte
	grants map[string]string
}

func (c *carrier) edgeKind() string {
	switch c.hello.GetKind() {
	case controlv1.ClientKind_CLIENT_KIND_GATEWAY:
		return "gateway"
	case controlv1.ClientKind_CLIENT_KIND_WEB_TERMINAL:
		return "web-terminal"
	default:
		return ""
	}
}

func (c *carrier) edgeAllows(machine, grant string) bool {
	if c == nil || c.client != clientEdge || grant == "" || c.bye.Load() {
		return false
	}
	scope := c.edgeScope.Load()
	return scope != nil && scope.grants[machine] == grant
}

func (r *Relay) validEdgeView(c *carrier, v *controlv1.MeshView) bool {
	if c.edgeKind() == "" || len(v.Machines)+len(v.Groups)+len(v.Edges) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, n := range v.Neighbors {
		id := n.GetMachineId()
		if id == "" || seen[id] || !n.GetDial() || n.GetReciprocal() || n.GetGrantId() == "" || len(n.GetPublicKey()) != ed25519.PublicKeySize || len(n.GetSignerProof()) == 0 || len(n.GetCardProof()) == 0 {
			return false
		}
		seen[id] = true
		m, ok := r.dir.identifyMachine(transport.KeyID(n.PublicKey))
		if !ok || m.removed || m.revoked || m.id != id || (c.edgeKind() == "gateway") != (len(n.Routes) > 0) {
			return false
		}
		for _, rt := range n.Routes {
			if rt.GetRouteId() == "" || rt.GetService() == "" || rt.GetPort() == 0 || rt.GetPort() == 22 || rt.GetPort() > 65535 {
				return false
			}
		}
	}
	return true
}

func newEdgeScope(view *controlv1.MeshView, digest [sha256.Size]byte) *edgeScope {
	s := &edgeScope{view: view, digest: digest, grants: map[string]string{}}
	for _, n := range view.Neighbors {
		s.grants[n.MachineId] = n.GrantId
	}
	return s
}

func (r *Relay) admitEdge(ctx context.Context, c *carrier) bool {
	if r.cfg.InsecureInternal || c.keyID == "" || c.hello.GetMachineId() != "" || c.hello.GetResume() || r.unknownKeyBlocked(c) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.ProofTimeout)
	defer cancel()
	view, digest, err := r.fetchMeshView(ctx, c)
	if err != nil {
		return false
	}
	c.edgeScope.Store(newEdgeScope(view, digest))
	return true
}

func (r *Relay) welcomeEdge(c *carrier) bool {
	sub := &meshSubscription{wake: make(chan struct{}, 1)}
	c.meshView.Store(sub)
	if c.send(edgeFrame(c.edgeScope.Load().view)) != nil {
		return false
	}
	// Recheck after registration to cover a feed event racing admission.
	go r.runMeshView(c, sub)
	return true
}

func edgeFrame(v *controlv1.MeshView) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: v}}
}

func (r *Relay) publishEdge(c *carrier, v *controlv1.MeshView, digest [sha256.Size]byte) bool {
	if old := c.edgeScope.Load(); old != nil && old.digest == digest {
		return true
	}
	c.edgeScope.Store(newEdgeScope(v, digest))
	r.hub.cutPipes(func(p *pipe) bool { return p.clientCarrier == c && !c.edgeAllows(p.machineID, p.grantID) }, refuseGrantRevoked)
	return c.send(edgeFrame(v)) == nil
}
