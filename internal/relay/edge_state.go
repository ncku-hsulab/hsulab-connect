package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

var errEdgeState = errors.New("invalid ingress scope")

// A replacement closes only changed attachments. Existing WebSockets survive
// unrelated additions and ordinary refreshes.
type edgeRoutes struct {
	mu     sync.RWMutex
	routes map[string]edgeAttachment
}

// The channel is also the HTTP pool generation. Keep its writable end
// alongside its immutable target so the two cannot drift on a refresh.
type edgeAttachment struct {
	GatewayRoute
	stop chan struct{}
}

func (e *edgeRoutes) resolve(_ context.Context, id string) (GatewayRoute, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rt, ok := e.routes[id]
	return rt.GatewayRoute, ok
}

func (e *edgeRoutes) replace(routes []internalfeed.EdgeRoute) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := make(map[string]edgeAttachment, len(routes))
	for _, m := range routes {
		if m.ID == "" || next[m.ID].Done != nil {
			return errEdgeState
		}
		rt := GatewayRoute{MachineID: m.MachineID, Service: policy.Service{Name: m.Service, Port: int(m.Port), Protocol: "HTTP", PublicRoute: true}, Port: m.Port}
		if old, ok := e.routes[m.ID]; ok && old.MachineID == rt.MachineID && old.Service == rt.Service && old.Port == rt.Port {
			next[m.ID] = old
			continue
		}
		stop := make(chan struct{})
		rt.Done = stop
		if rt.approvedPort() == 0 {
			return errEdgeState
		}
		next[m.ID] = edgeAttachment{GatewayRoute: rt, stop: stop}
	}
	for id, old := range e.routes {
		if next[id].Done != old.Done {
			close(old.stop)
		}
	}
	e.routes = next
	return nil
}

// Decode into a private directory first. Readers never observe a partial
// update. The terminal never receives device chains, roles or machine policy.
func (r *Relay) replaceTerminal(state internalfeed.EdgeState) error {
	if len(state.Routes) > 0 {
		return errEdgeState
	}
	tmp := &Relay{dir: newDirectory(), log: r.log, metrics: r.metrics}
	for _, m := range state.Machines {
		pub, err := policy.DecodeBase64URL(m.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || policy.KeyIDFor(pub) != m.KeyID || m.ID == "" || tmp.dir.machines[m.ID] != nil {
			return errEdgeState
		}
		tmp.dir.setMachineKey(m.ID, m.KeyID, pub, m.Owner)
	}
	for _, raw := range state.TerminalKeys {
		var head feedHead
		if json.Unmarshal(raw, &head) != nil || head.Kind != kindTerminalKey || tmp.dir.machines[head.MachineID] == nil {
			return errEdgeState
		}
		tmp.applyTerminalKey(head, raw)
	}
	for _, raw := range state.Changes {
		var head feedHead
		if json.Unmarshal(raw, &head) != nil || head.Kind != kindAccessChange {
			return errEdgeState
		}
		before := len(tmp.dir.changes)
		tmp.applyAccessChange(head, raw)
		if len(tmp.dir.changes) != before+1 {
			return errEdgeState
		}
	}
	d, n := r.dir, tmp.dir
	d.mu.Lock()
	old := d.machines
	if d.terminalUpdated != nil {
		close(d.terminalUpdated)
	}
	d.terminalUpdated = make(chan struct{})
	d.machines, d.machineByKey, d.terminalKeys = n.machines, n.machineByKey, n.terminalKeys
	d.changes, d.disabledUsers, d.revokedGrants, d.revokedKeys = n.changes, n.disabledUsers, n.revokedGrants, n.revokedKeys
	d.mu.Unlock()
	r.hub.cutPipes(func(p *pipe) bool {
		k, ok := d.terminalKey(p.keyID, time.Now())
		m := old[p.machineID]
		return !ok || m == nil || n.machines[p.machineID] == nil || n.machines[p.machineID].keyID != m.keyID || k.machineID != p.machineID || k.userID != p.userID
	}, goodbyeRevoked)
	for _, change := range n.changes {
		for _, effect := range r.changeEffects(change) {
			effect()
		}
	}
	return nil
}

func (d *directory) adminRemoved(user string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, c := range d.changes {
		if c.kind == accesschange.KindAdminRemoved && c.userID == user {
			return true
		}
	}
	return false
}
