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
	routes map[string]GatewayRoute
	stops  map[string]chan struct{}
}

func (e *edgeRoutes) resolve(_ context.Context, id string) (GatewayRoute, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rt, ok := e.routes[id]
	return rt, ok
}

func (e *edgeRoutes) replace(routes []internalfeed.EdgeRoute) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	stops := make(map[string]chan struct{}, len(routes))
	next := make(map[string]GatewayRoute, len(routes))
	for _, m := range routes {
		if m.ID == "" || next[m.ID].Done != nil {
			return errEdgeState
		}
		rt := GatewayRoute{MachineID: m.MachineID, Service: policy.Service{Name: m.Service, Port: int(m.Port), Protocol: "HTTP", PublicRoute: true}, Port: m.Port}
		if old, ok := e.routes[m.ID]; ok && old.MachineID == rt.MachineID && old.Service == rt.Service && old.Port == rt.Port {
			rt = old
			stops[m.ID] = e.stops[m.ID]
		} else {
			stops[m.ID] = make(chan struct{})
			rt.Done = stops[m.ID]
		}
		if rt.approvedPort() == 0 {
			return errEdgeState
		}
		next[m.ID] = rt
	}
	for id, old := range e.routes {
		if next[id].Done != old.Done {
			close(e.stops[id])
		}
	}
	e.routes, e.stops = next, stops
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
		if err != nil || len(pub) != ed25519.PublicKeySize || policy.KeyIDFor(pub) != m.KeyID || m.ID == "" || m.Owner == "" || tmp.dir.machines[m.ID] != nil {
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
