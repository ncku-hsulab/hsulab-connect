package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// One worker per active mesh control stream. No policy data is shared across
// carriers. A hint invalidates even an HTTP response currently in flight.
type meshSubscription struct {
	generation atomic.Uint64
	wake       chan struct{}
}

func (r *Relay) startMeshView(c *carrier) {
	if !slices.Contains(c.hello.GetCaps(), "mesh") || !r.currentMeshCarrier(c) {
		return
	}
	sub := &meshSubscription{wake: make(chan struct{}, 1)}
	if c.meshView.CompareAndSwap(nil, sub) {
		go r.runMeshView(c, sub)
	}
}

func (r *Relay) invalidateMeshViews() {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	for c := range r.hub.carriers {
		if sub := c.meshView.Load(); sub != nil {
			sub.generation.Add(1)
			select {
			case sub.wake <- struct{}{}:
			default:
			}
		}
	}
}

func (r *Relay) activeMeshView(c *carrier) bool {
	return !c.bye.Load() && !r.shuttingDown() && (c.client == clientEdge || (r.hub.activeCarrier(c.machineID) == c && r.currentMeshCarrier(c)))
}

func (r *Relay) runMeshView(c *carrier, sub *meshSubscription) {
	defer c.meshView.CompareAndSwap(sub, nil)
	timer := time.NewTimer(0)
	defer timer.Stop()
	backoff := time.Second
	var last [sha256.Size]byte
	published, scheduled := false, false
	for {
		select {
		case <-c.sess.Done():
			return
		case <-r.closing:
			return
		case <-sub.wake:
			// Bound the debounce interval even under a continuous feed.
			if !scheduled {
				timer.Reset(viewRefreshDelay)
				scheduled = true
			}
			continue
		case <-timer.C:
			scheduled = false
		}
		if !r.activeMeshView(c) {
			return
		}
		epoch := sub.generation.Load()
		ctx, cancel := context.WithTimeout(context.Background(), r.cfg.ProofTimeout)
		view, digest, err := r.fetchMeshView(ctx, c)
		cancel()
		if epoch != sub.generation.Load() {
			continue
		}
		if c.client == clientEdge {
			if err != nil {
				c.edgeScope.Store(nil)
				c.close()
				return
			}
			timer.Reset(2 * time.Minute)
			if !r.publishEdge(c, view, digest) {
				c.close()
				return
			}
			continue
		}
		if err != nil {
			// Fail closed after losing an already published snapshot. A
			// transient failure only pauses mesh, never the control session.
			r.itemError(kindAccessView, "mesh_view_unavailable")
			view = &controlv1.MeshView{}
			timer.Reset(backoff)
			backoff = min(backoff*2, 30*time.Second)
		} else {
			backoff = time.Second
			// An unchanged policy can still need a fresh signer proof.
			if len(view.GetMachines()) > 0 {
				timer.Reset(2 * time.Minute)
			}
		}
		active := len(view.GetMachines()) != 0
		if published == active && (!active || digest == last) {
			continue
		}
		// The subscription may have changed while waiting for another
		// frame. Recheck after acquiring the writer, not before queuing.
		c.writeMu.Lock()
		if !r.activeMeshView(c) || !c.welcomed || c.ctrl == nil {
			c.writeMu.Unlock()
			return
		}
		if sub.generation.Load() != epoch {
			c.writeMu.Unlock()
			continue
		}
		err = c.writeLocked(&controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: view}})
		c.writeMu.Unlock()
		if err != nil {
			c.close()
			return
		}
		published, last = active, digest
	}
}

var errMeshView = errors.New("invalid mesh view")

func (r *Relay) fetchMeshView(ctx context.Context, c *carrier) (*controlv1.MeshView, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	path := "/internal/mesh-view?machine=" + url.QueryEscape(c.machineID)
	if c.client == clientEdge {
		path = "/internal/mesh-edge-view?kind=" + url.QueryEscape(c.edgeKind()) + "&key=" + url.QueryEscape(c.keyID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.FeedURL+path, nil)
	if err != nil {
		return nil, empty, errMeshView
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return nil, empty, errMeshView
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxFrameBytes {
		return nil, empty, errMeshView
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFrameBytes+1))
	if err != nil || len(raw) > maxFrameBytes {
		return nil, empty, errMeshView
	}
	view := &controlv1.MeshView{}
	if proto.Unmarshal(raw, view) != nil || proto.Size(&controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: view}}) > maxFrameBytes || !r.meshScope(c, view) {
		return nil, empty, errMeshView
	}
	return view, sha256.Sum256(raw), nil
}

// The API filters the rows. Double-check the enrolled identities before
// disclosure. Only a personal owner's own machines are in this first scope.
func (r *Relay) meshScope(c *carrier, v *controlv1.MeshView) bool {
	if c.client == clientEdge {
		return len(v.GetGroupPairs()) == 0 && r.validEdgeView(c, v)
	}
	if len(v.GetGroups()) != 0 {
		return false
	}
	found := false
	disclosed := map[string]bool{}
	paired := map[string]bool{}
	for _, pair := range v.GetGroupPairs() {
		var proof docs.PairProof
		if len(pair.GetApproval()) == 0 || json.Unmarshal(pair.GetPairProof(), &proof) != nil || proof.Source.MachineID != c.machineID || proof.Target.MachineID == "" || proof.Target.MachineID == c.machineID {
			return false
		}
		raw, err := jcs.Marshal(proof)
		if err != nil || !bytes.Equal(raw, pair.GetPairProof()) {
			return false
		}
		paired[proof.Target.MachineID] = true
	}
	for _, m := range v.GetMachines() {
		if len(m.GetPublicKey()) != ed25519.PublicKeySize || len(m.GetGenesisPolicy()) == 0 || len(m.GetPolicies()) == 0 {
			return false
		}
		key := transport.KeyID(m.GetPublicKey())
		identity, ok := r.dir.identifyMachine(key)
		if !ok || identity.removed || identity.revoked || identity.owner != c.userID || identity.id != m.GetMachineId() {
			return false
		}
		if (identity.owner == "" && len(m.Approvals) != len(m.Policies)) || (identity.owner != "" && len(m.Approvals) != 0) {
			return false
		}
		disclosed[identity.id] = true
		if identity.id == c.machineID {
			if found || key != c.keyID {
				return false
			}
			found = true
		} else if c.userID == "" {
			return false
		}
	}
	seen := make(map[string]bool, 2)
	for _, edge := range v.GetEdges() {
		kind := edge.GetKind()
		if !found || (kind != "gateway" && kind != "web-terminal") || seen[kind] || len(edge.GetSignerProof()) == 0 {
			return false
		}
		seen[kind] = true
	}
	for _, n := range v.GetNeighbors() {
		if !found || len(n.GetPublicKey()) != ed25519.PublicKeySize || len(n.GetCardProof()) == 0 || len(n.GetSignerProof()) == 0 || n.GetGrantId() == "" {
			return false
		}
		peer, ok := r.dir.identifyMachine(transport.KeyID(n.GetPublicKey()))
		if !ok || peer.removed || peer.revoked || disclosed[peer.id] {
			return false
		}
		disclosed[peer.id] = true
		if paired[peer.id] && n.GetReciprocal() {
			continue
		}
		if peer.owner == c.userID || (peer.owner == "" && !n.GetDial()) || (c.userID == "" && n.GetDial()) {
			return false
		}
	}
	for id := range paired {
		if !disclosed[id] {
			return false
		}
	}
	return found || len(v.GetMachines()) == 0
}
