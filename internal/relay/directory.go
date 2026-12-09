package relay

import (
	"crypto/ed25519"
	"sort"
	"sync"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// directory is the relay's view of the connect-api feed (PROTOCOL.md section 7). It holds public
// keys, the machine's current signed policy as forwarded (never verified here: the machine checks
// it), revocations and routes. Nothing in it can create a grant or a policy.
type directory struct {
	mu sync.RWMutex

	// roster is the latest administrator roster chain from the feed (hsulab.admin-roster/1), ascending from the genesis.
	// rosterVersion is its version; an older chain never replaces a newer one.
	roster        [][]byte
	rosterVersion uint64

	machines     map[string]*machineRec
	machineByKey map[string]string
	devices      map[string]deviceRec
	revokedKeys  map[string]bool
	// revokedGrants never resets: a revoked grant is never accepted again.
	revokedGrants map[string]bool
	disabledUsers map[string]bool
	routes        map[string]routeRec
	// globalRevs holds the device_key revocations, which apply to every machine. They are replayed
	// to each machine on every Welcome.
	globalRevs []revocationRec
	// accessViews is the latest AccessView per owner user ID, as connect-api computed it.
	accessViews map[string]*controlv1.AccessView
	// reductions holds the active reductions per machine, keyed by reduction ID (PROTOCOL.md 12.1a).
	// A cleared reduction is removed; the relay replays the rest on every Welcome.
	reductions map[string]map[string]reductionRec
	// pendingRemovals holds the account removals of each machine that the daemon has not answered yet,
	// keyed by removalId. They are replayed on every Welcome until a result or expiry (PROTOCOL.md 12.1a).
	pendingRemovals map[string]map[string]pendingRemoval
	// portalPins is the newest Portal key pin envelope of each machine, replayed on every Welcome.
	portalPins map[string][]byte
	// terminalKeys holds the live browser terminal keys by key ID (PROTOCOL.md 12.8).
	terminalKeys map[string]terminalKeyRec
	lastSeq      uint64
}

// pendingRemoval is an account removal waiting for the machine's AccountRemovalResult.
type pendingRemoval struct {
	removalID string
	seq       uint64
	document  []byte
	expiresAt time.Time
}

// reductionRec is one active access reduction of a machine.
type reductionRec struct {
	id         string
	seq        uint64
	kind       string
	target     string
	serverTime time.Time
}

// machineRec is one enrolled machine.
type machineRec struct {
	id      string
	keyID   string
	pub     ed25519.PublicKey
	owner   string
	removed bool
	policy  *policyRec
	revs    []revocationRec
	routes  map[string]bool
	// autoUpdate is the machine's auto-update setting. A machine without a stored value updates.
	autoUpdate bool
}

// policyRec is the latest policy version of a machine, as the relay forwards it.
type policyRec struct {
	version  uint64
	headHash string
	envelope []byte
	services map[string]serviceInfo
}

// serviceInfo is the part of a service entry the relay checks coarsely.
type serviceInfo struct {
	publicRoute bool
}

// deviceRec is a CLI device key (Ed25519) in a user's chain.
type deviceRec struct {
	keyID   string
	userID  string
	revoked bool
}

// routeRec is an app route attached to a machine.
type routeRec struct {
	id        string
	machineID string
	service   string
	port      uint32
}

// revocationRec is one revocation item kept for replay on every Welcome of the machine it applies to.
type revocationRec struct {
	seq       uint64
	kind      string
	grantID   string
	subjectID string
	// revokedAtChainSeq is set for device_key items only (PROTOCOL.md section 12.2).
	revokedAtChainSeq uint64
	// revokedAtHeadHash is the canonical chain head at revokedAtChainSeq (PROTOCOL.md 12.1a), set with it.
	revokedAtHeadHash string
	// keyRevocation is the canonical signed hsulab.key-revocation/1 envelope of a device_key revocation (protocol v0.9).
	// Nil for an unsigned revocation.
	keyRevocation []byte
}

// setRoster stores a roster chain from the feed unless it is older than the one held.
func (d *directory) setRoster(version uint64, versions [][]byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if version < d.rosterVersion {
		return
	}
	d.rosterVersion = version
	d.roster = versions
}

// rosterChain returns the held roster chain, or false before any roster is known.
func (d *directory) rosterChain() ([][]byte, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.roster) == 0 {
		return nil, false
	}
	return d.roster, true
}

func newDirectory() *directory {
	return &directory{
		machines:        make(map[string]*machineRec),
		machineByKey:    make(map[string]string),
		devices:         make(map[string]deviceRec),
		revokedKeys:     make(map[string]bool),
		revokedGrants:   make(map[string]bool),
		disabledUsers:   make(map[string]bool),
		routes:          make(map[string]routeRec),
		accessViews:     make(map[string]*controlv1.AccessView),
		reductions:      make(map[string]map[string]reductionRec),
		pendingRemovals: make(map[string]map[string]pendingRemoval),
		portalPins:      make(map[string][]byte),
		terminalKeys:    make(map[string]terminalKeyRec),
	}
}

// machineLocked returns the record for id, creating an empty one for an id seen before its key.
func (d *directory) machineLocked(id string) *machineRec {
	m, ok := d.machines[id]
	if !ok {
		m = &machineRec{id: id, routes: make(map[string]bool), autoUpdate: true}
		d.machines[id] = m
	}
	return m
}

// machineIdentity is what the handshake needs to know about a machine key.
type machineIdentity struct {
	id      string
	owner   string
	removed bool
	revoked bool
}

// identifyMachine looks up a machine by its key ID.
func (d *directory) identifyMachine(keyID string) (machineIdentity, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	id, ok := d.machineByKey[keyID]
	if !ok {
		return machineIdentity{}, false
	}
	m := d.machines[id]
	return machineIdentity{id: id, owner: m.owner, removed: m.removed, revoked: d.revokedKeys[keyID]}, true
}

// identifyDevice returns the user of an active CLI device key. A key of a disabled user or a
// revoked key is reported through its reason, so that Goodbye can say why.
func (d *directory) identifyDevice(keyID string) (userID string, reason string, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	dev, known := d.devices[keyID]
	revoked := d.revokedKeys[keyID]
	if !known && !revoked {
		return "", "", false
	}
	// A key can be revoked before the relay ever saw it in a chain; it is still a registered key
	// (so it gets a reason and no penalty), but it has no user.
	switch {
	case dev.revoked || revoked:
		return dev.userID, goodbyeRevoked, true
	case d.disabledUsers[dev.userID]:
		return dev.userID, goodbyeUserDisabled, true
	}
	return dev.userID, "", true
}

// requesterReason reports why a requester may no longer open streams, or "" when it may.
func (d *directory) requesterReason(keyID, userID string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.revokedKeys[keyID] {
		return goodbyeRevoked
	}
	if d.disabledUsers[userID] {
		return goodbyeUserDisabled
	}
	return ""
}

// grantRevoked reports whether a grant ID was revoked.
func (d *directory) grantRevoked(grantID string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.revokedGrants[grantID]
}

// targetState is the coarse check for a target machine: online is decided by the hub.
type targetState struct {
	known   bool
	removed bool
	owner   string
	service serviceInfo
	hasSvc  bool
}

// target returns the owner and, when service is not empty, the service entry of the machine's
// current policy.
func (d *directory) target(machineID, service string) targetState {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.machines[machineID]
	if !ok {
		return targetState{}
	}
	st := targetState{known: true, removed: m.removed, owner: m.owner}
	if m.policy != nil && service != "" {
		st.service, st.hasSvc = m.policy.services[service]
	}
	return st
}

// routeTarget returns the route and whether its service is public on the machine's policy.
func (d *directory) routeTarget(routeID string) (routeRec, serviceInfo, bool, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rt, ok := d.routes[routeID]
	if !ok {
		return routeRec{}, serviceInfo{}, false, false
	}
	m := d.machines[rt.machineID]
	if m == nil || m.removed || m.policy == nil {
		return rt, serviceInfo{}, false, true
	}
	svc, found := m.policy.services[rt.service]
	return rt, svc, found, true
}

// revocationsFor returns every revocation that still applies to a machine, in seq order: its own
// grant and device-key items, and the global device-key items. Revocations never expire, so the
// full list is replayed on every Welcome (PROTOCOL.md section 12.1, S1 follow-ups).
func (d *directory) revocationsFor(machineID string) []revocationRec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []revocationRec
	if m, ok := d.machines[machineID]; ok {
		for _, rv := range m.revs {
			if rv.kind != "machine_removed" {
				out = append(out, rv)
			}
		}
	}
	out = append(out, d.globalRevs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// reductionsFor returns the active reductions of a machine in seq order.
func (d *directory) reductionsFor(machineID string) []reductionRec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]reductionRec, 0, len(d.reductions[machineID]))
	for _, rd := range d.reductions[machineID] {
		out = append(out, rd)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// setReduction stores an active reduction.
func (d *directory) setReduction(machineID string, rec reductionRec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.reductions[machineID] == nil {
		d.reductions[machineID] = make(map[string]reductionRec)
	}
	d.reductions[machineID][rec.id] = rec
}

// clearReduction removes a reduction that a later signed version superseded.
func (d *directory) clearReduction(machineID, id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.reductions[machineID], id)
}

// accessViewOf returns the latest access view of an owner, or nil.
func (d *directory) accessViewOf(owner string) *controlv1.AccessView {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.accessViews[owner]
}

// setAccessView stores a view when its version is greater than the stored one. It reports whether
// the view was stored.
func (d *directory) setAccessView(owner string, view *controlv1.AccessView) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cur, ok := d.accessViews[owner]; ok && view.GetVersion() <= cur.GetVersion() {
		return false
	}
	d.accessViews[owner] = view
	return true
}

// currentPolicy returns the latest policy of a machine, if any.
func (d *directory) currentPolicy(machineID string) (policyRec, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.machines[machineID]
	if !ok || m.policy == nil {
		return policyRec{}, false
	}
	return *m.policy, true
}

// routesOf returns the routes attached to a machine.
func (d *directory) routesOf(machineID string) []routeRec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.machines[machineID]
	if !ok {
		return nil
	}
	out := make([]routeRec, 0, len(m.routes))
	for id := range m.routes {
		out = append(out, d.routes[id])
	}
	return out
}

// machineKey returns the public key and owner used to verify documents from the machine.
func (d *directory) machineKey(machineID string) (ed25519.PublicKey, string, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.machines[machineID]
	if !ok || m.pub == nil {
		return nil, "", false
	}
	return m.pub, m.owner, true
}

// ownedMachines returns the IDs of the machines the owner has, except except.
func (d *directory) ownedMachines(owner, except string) []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []string
	for id, m := range d.machines {
		if m.owner == owner && id != except && !m.removed {
			out = append(out, id)
		}
	}
	return out
}

// lastFeedSeq returns the last applied feed sequence number.
func (d *directory) lastFeedSeq() uint64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastSeq
}

// setSeq records the last applied feed sequence number.
func (d *directory) setSeq(seq uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if seq > d.lastSeq {
		d.lastSeq = seq
	}
}

// setMachineKey records the active key and owner of a machine.
func (d *directory) setMachineKey(machineID, keyID string, pub ed25519.PublicKey, owner string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.machineLocked(machineID)
	if m.keyID != "" && m.keyID != keyID {
		delete(d.machineByKey, m.keyID)
	}
	m.keyID = keyID
	m.pub = pub
	m.owner = owner
	d.machineByKey[keyID] = machineID
}

// addDevice records an active CLI device key of a user.
func (d *directory) addDevice(keyID, userID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.devices[keyID]; !ok {
		d.devices[keyID] = deviceRec{keyID: keyID, userID: userID}
	}
}

// revokeDevice marks a key as revoked. A revoked key never becomes active again.
func (d *directory) revokeDevice(keyID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.revokedKeys[keyID] = true
	if dev, ok := d.devices[keyID]; ok {
		dev.revoked = true
		d.devices[keyID] = dev
	}
}

// revokeGrant flags a grant as revoked. The flag is never cleared.
func (d *directory) revokeGrant(grantID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.revokedGrants[grantID] = true
}

// recordRevocation keeps a revocation for replay on every Welcome. A device_key item without a
// machine is global and is kept for all machines. Other items without a machine are not kept.
func (d *directory) recordRevocation(machineID string, rec revocationRec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if machineID == "" {
		if rec.kind == "device_key" {
			d.globalRevs = append(d.globalRevs, rec)
		}
		return
	}
	m := d.machineLocked(machineID)
	m.revs = append(m.revs, rec)
}

// disableUser marks a user as disabled; their CLI sessions and streams are cut.
func (d *directory) disableUser(userID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.disabledUsers[userID] = true
}

// removeMachine marks a machine as removed. Its keys stop identifying it.
func (d *directory) removeMachine(machineID string, seq uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.machineLocked(machineID)
	m.removed = true
	m.revs = append(m.revs, revocationRec{seq: seq, kind: "machine_removed", subjectID: machineID})
	if m.keyID != "" {
		d.revokedKeys[m.keyID] = true
	}
}

// setPolicy stores a policy when it is newer than the one held. It reports whether it changed.
func (d *directory) setPolicy(machineID string, rec policyRec) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := d.machineLocked(machineID)
	if m.policy != nil && rec.version <= m.policy.version {
		return false
	}
	m.policy = &policyRec{version: rec.version, headHash: rec.headHash, envelope: rec.envelope, services: rec.services}
	return true
}

// setRoute attaches a route to its machine.
func (d *directory) setRoute(rt routeRec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.routes[rt.id] = rt
	d.machineLocked(rt.machineID).routes[rt.id] = true
}

// removeRoute detaches a route from its machine.
func (d *directory) removeRoute(routeID, machineID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.routes, routeID)
	if m, ok := d.machines[machineID]; ok {
		delete(m.routes, routeID)
	}
}

// setAutoUpdate stores the auto-update setting of a machine.
func (d *directory) setAutoUpdate(machineID string, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.machineLocked(machineID).autoUpdate = on
}

// autoUpdateOf returns the stored auto-update setting. A machine the relay has not seen updates.
func (d *directory) autoUpdateOf(machineID string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	m, ok := d.machines[machineID]
	if !ok {
		return true
	}
	return m.autoUpdate
}

// knownMachine reports whether the feed has told the relay about the machine.
func (d *directory) knownMachine(machineID string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.machines[machineID]
	return ok
}

// setPendingRemoval queues a removal for a machine until its result arrives.
func (d *directory) setPendingRemoval(machineID string, rec pendingRemoval) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pendingRemovals[machineID] == nil {
		d.pendingRemovals[machineID] = make(map[string]pendingRemoval)
	}
	d.pendingRemovals[machineID][rec.removalID] = rec
}

// dropPendingRemoval forgets a removal once the daemon has answered it.
func (d *directory) dropPendingRemoval(machineID, removalID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.pendingRemovals[machineID], removalID)
}

// pendingRemovalsFor returns the unexpired removals of a machine in feed order.
func (d *directory) pendingRemovalsFor(machineID string, now time.Time) []pendingRemoval {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]pendingRemoval, 0, len(d.pendingRemovals[machineID]))
	for _, rec := range d.pendingRemovals[machineID] {
		if now.Before(rec.expiresAt) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// setPortalPin stores the newest Portal key pin of a machine.
func (d *directory) setPortalPin(machineID string, doc []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.portalPins[machineID] = doc
}

// portalPinOf returns the stored Portal key pin of a machine, if any.
func (d *directory) portalPinOf(machineID string) ([]byte, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	doc, ok := d.portalPins[machineID]
	return doc, ok
}
