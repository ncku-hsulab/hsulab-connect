package relay

import (
	"crypto/ed25519"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
)

// directory is the relay's view of the connect-api feed (PROTOCOL.md section 7). It holds public
// keys, the machine's current signed policy as forwarded (never verified here: the machine checks
// it), revocations and routes. Nothing in it can create a grant or a policy.
type directory struct {
	mu sync.RWMutex

	machines     map[string]*machineRec
	machineByKey map[string]string
	// devices lists the members whose chains hold a CLI device key, by key ID, in the order the relay learned them. One
	// computer may use the same key for two accounts.
	devices map[string][]string
	// revokedKeys holds a revocation for the member whose chain it names only (PROTOCOL.md 12.35, rule 5).
	revokedKeys map[memberKey]bool
	// revokedGrants never resets: a revoked grant is never accepted again.
	revokedGrants map[string]bool
	disabledUsers map[string]bool
	routes        map[string]routeRec
	// accessViews is the latest AccessView per owner user ID, as connect-api computed it.
	accessViews map[string]*controlv1.AccessView
	// staleViews names the owners whose held view an access_view hint made stale (PROTOCOL.md 12.17).
	staleViews map[string]bool
	// changes holds the access changes in force, keyed by change ID (PROTOCOL.md 12.15). A cleared change is removed. The
	// relay replays the key, grant and policy-reduction changes to a machine on every Welcome.
	changes map[string]changeRec
	// pendingRemovals holds the account removals of each machine that the daemon has not answered yet,
	// keyed by removalId. They are replayed on every Welcome until a result or expiry (PROTOCOL.md 12.1a).
	pendingRemovals map[string]map[string]pendingRemoval
	// terminalKeys holds the live browser terminal keys by key ID (PROTOCOL.md 12.8).
	terminalKeys map[string]terminalKeyRec
	// Only the independent terminal edge receives periodic snapshots.
	terminalUpdated chan struct{}
	lastSeq         uint64
}

// pendingRemoval is an account removal waiting for the machine's AccountRemovalResult.
type pendingRemoval struct {
	removalID string
	seq       uint64
	document  []byte
	expiresAt time.Time
}

// machineRec is one enrolled machine.
type machineRec struct {
	id      string
	keyID   string
	pub     ed25519.PublicKey
	owner   string
	removed bool
	policy  *policyRec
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
	// feedSeq is the feed position of the policy item that accepted the version (Policy.feed_seq). 0 for a version
	// loaded from the snapshot, whose items carry the snapshot position instead: the reductions still in force were
	// all accepted after it, so 0 (clear nothing) is exact.
	feedSeq uint64
}

// serviceInfo is the part of a service entry the relay checks coarsely.
type serviceInfo struct {
	publicRoute bool
}

// memberKey is a key as one member uses it.
type memberKey struct{ userID, keyID string }

// routeRec is an app route attached to a machine.
type routeRec struct {
	id        string
	machineID string
	service   string
	port      uint32
}

// changeRec is one access change the relay holds (PROTOCOL.md 12.15). The fields a kind does not use are empty.
type changeRec struct {
	id        string
	seq       uint64
	kind      string
	machineID string // empty for the global kinds
	userID    string
	grantID   string
	keyID     string
	target    string
	reason    string
	// chainSeq and headHash are the chain position of a device or session key revocation (PROTOCOL.md 12.1a).
	chainSeq uint64
	headHash string
	// envelope is the canonical signed hsulab.key-revocation/1 document of a device key revocation. Nil when it has none.
	envelope   []byte
	serverTime time.Time
}

func newDirectory() *directory {
	return &directory{
		machines:        make(map[string]*machineRec),
		machineByKey:    make(map[string]string),
		devices:         make(map[string][]string),
		revokedKeys:     make(map[memberKey]bool),
		revokedGrants:   make(map[string]bool),
		disabledUsers:   make(map[string]bool),
		routes:          make(map[string]routeRec),
		accessViews:     make(map[string]*controlv1.AccessView),
		staleViews:      make(map[string]bool),
		changes:         make(map[string]changeRec),
		pendingRemovals: make(map[string]map[string]pendingRemoval),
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

// identifyMachine looks up a machine by its key ID. Only its owner's chain can revoke its key: a lab machine has no owner,
// so it ends by removal alone (PROTOCOL.md 12.7).
func (d *directory) identifyMachine(keyID string) (machineIdentity, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	id, ok := d.machineByKey[keyID]
	if !ok {
		return machineIdentity{}, false
	}
	m := d.machines[id]
	return machineIdentity{id: id, owner: m.owner, removed: m.removed, revoked: d.revokedKeys[memberKey{m.owner, keyID}]}, true
}

// identifyDevice returns the member a CLI device key acts for: the first one that lists the key and may use it. When none
// may, the reason of the first one tells Goodbye why.
func (d *directory) identifyDevice(keyID string) (userID string, reason string, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	users := d.devices[keyID]
	if len(users) == 0 {
		return "", "", false
	}
	for _, user := range users {
		if d.requesterReasonLocked(keyID, user) == "" {
			return user, "", true
		}
	}
	return users[0], d.requesterReasonLocked(keyID, users[0]), true
}

// requesterReason reports why a requester may no longer open streams, or "" when it may.
func (d *directory) requesterReason(keyID, userID string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.requesterReasonLocked(keyID, userID)
}

func (d *directory) requesterReasonLocked(keyID, userID string) string {
	if d.revokedKeys[memberKey{userID, keyID}] {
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

// putChange stores a change in force and sets the admission state it implies: revoked keys and grants, disabled users and
// removed machines. The state is lifted only by a cleared change (dropChange).
func (d *directory) putChange(rec changeRec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.changes[rec.id] = rec
	switch rec.kind {
	case accesschange.KindDeviceKey, accesschange.KindSessionKey:
		d.revokedKeys[memberKey{rec.userID, rec.keyID}] = true
		// A key can be revoked before the relay saw it in a chain. It is still a known key, so it gets a reason and no
		// penalty.
		d.addDeviceLocked(rec.keyID, rec.userID)
	case accesschange.KindGrantRevoked, accesschange.KindGrantExpired:
		d.revokedGrants[rec.grantID] = true
	case accesschange.KindUserDisabled:
		d.disabledUsers[rec.userID] = true
	case accesschange.KindMachineRemoved:
		m := d.machineLocked(rec.machineID)
		m.removed = true
		if m.keyID != "" {
			d.revokedKeys[memberKey{m.owner, m.keyID}] = true
		}
	}
}

// changeCounts returns the access changes in force by kind.
func (d *directory) changeCounts() map[string]int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := map[string]int{}
	for _, rec := range d.changes {
		out[changeKindLabel(rec.kind)]++
	}
	return out
}

// dropChange removes a cleared change. A cleared user_disabled lifts the disabled state of its user; nothing else is lifted:
// a revoked key or grant never becomes active again.
func (d *directory) dropChange(id string) (changeRec, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec, ok := d.changes[id]
	if !ok {
		return changeRec{}, false
	}
	delete(d.changes, id)
	if rec.kind == accesschange.KindUserDisabled {
		delete(d.disabledUsers, rec.userID)
	}
	return rec, true
}

// revocationsFor returns the key and grant changes that still apply to a machine, in seq order: the global key changes and
// the machine's grant changes. They never expire, so the full list is replayed on every Welcome (PROTOCOL.md 12.1, S1).
func (d *directory) revocationsFor(machineID string) []changeRec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []changeRec
	for _, rec := range d.changes {
		switch rec.kind {
		case accesschange.KindDeviceKey, accesschange.KindSessionKey:
			if rec.machineID == "" {
				out = append(out, rec)
			}
		case accesschange.KindGrantRevoked, accesschange.KindGrantExpired:
			if rec.machineID == machineID {
				out = append(out, rec)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// reductionsFor returns the policy reductions of a machine that are in force, in seq order.
func (d *directory) reductionsFor(machineID string) []changeRec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []changeRec
	for _, rec := range d.changes {
		if rec.machineID == machineID && isPolicyChange(rec.kind) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// accessViewOf returns the held access view of an owner, or nil.
func (d *directory) accessViewOf(owner string) *controlv1.AccessView {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.accessViews[owner]
}

// accessViewStale reports whether the held view of an owner may be out of date (an access_view hint arrived since it
// was read).
func (d *directory) accessViewStale(owner string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.staleViews[owner]
}

// markAccessViewsStale marks every held view as possibly out of date.
func (d *directory) markAccessViewsStale() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for owner := range d.accessViews {
		d.staleViews[owner] = true
	}
}

// setAccessView stores a view read from connect-api. It reports whether the entries changed; when they did not, the
// held view keeps its version, so the daemons are not sent the same view again.
func (d *directory) setAccessView(owner string, view *controlv1.AccessView) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.staleViews, owner)
	if cur, ok := d.accessViews[owner]; ok && sameEntries(cur, view) {
		return false
	}
	d.accessViews[owner] = view
	return true
}

// sameEntries reports whether two views list the same entries.
func sameEntries(a, b *controlv1.AccessView) bool {
	if len(a.GetEntries()) != len(b.GetEntries()) {
		return false
	}
	for i := range a.GetEntries() {
		if !proto.Equal(a.GetEntries()[i], b.GetEntries()[i]) {
			return false
		}
	}
	return true
}

// ownerOf returns the owner of a machine, or "".
func (d *directory) ownerOf(machineID string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if m, ok := d.machines[machineID]; ok {
		return m.owner
	}
	return ""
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

// addDevice records a CLI device key of a user.
func (d *directory) addDevice(keyID, userID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addDeviceLocked(keyID, userID)
}

func (d *directory) addDeviceLocked(keyID, userID string) {
	if !slices.Contains(d.devices[keyID], userID) {
		d.devices[keyID] = append(d.devices[keyID], userID)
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
	m.policy = &policyRec{version: rec.version, headHash: rec.headHash, envelope: rec.envelope, services: rec.services, feedSeq: rec.feedSeq}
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
