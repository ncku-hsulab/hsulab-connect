package relay

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Goodbye reasons. They are stable codes sent to clients and counted in metrics.
const (
	goodbyeUnknownKey   = "unknown_key"
	goodbyeRevoked      = "revoked"
	goodbyeRemoved      = "removed"
	goodbyeUserDisabled = "user_disabled"
	goodbyeReplaced     = "replaced"
	goodbyeShutdown     = "shutdown"
	goodbyeNotReady     = "not_ready"
	goodbyeReduced      = "reduced"
	goodbyeProtoVersion = "proto_version"
	goodbyeHelloInvalid = "hello_invalid"
	goodbyeMachineMatch = "machine_mismatch"
)

// Retry hints of the retryable Goodbye reasons (not_ready, shutdown). Each carrier gets its own random wait,
// retryMinMS plus up to a spread that grows with the fleet the relay is turning away (retryPerCarrierMS each, at least
// retryMinSpreadMS, at most retryMaxSpreadMS). 1000 daemons spread over about 5 s, 10k over 30 s, so a restart
// meets about 200–330 handshakes a second instead of all of them at once (PROTOCOL.md 12.27).
const (
	retryMinMS        = 1000
	retryMinSpreadMS  = 4000
	retryMaxSpreadMS  = 30000
	retryPerCarrierMS = 4
)

// writeTimeout bounds one control frame write. A peer that stops reading is closed.
const writeTimeout = 10 * time.Second

// Budget errors name the first protective budget a stream would exceed (PROTOCOL.md 8.8, F). Each maps to its own
// refusal code, so the metrics show which budget was hit.
var (
	errStreamLimit       = errors.New("relay: stream limit reached for machine")
	errUserStreamLimit   = errors.New("relay: stream limit reached for user on machine")
	errDeviceStreamLimit = errors.New("relay: stream limit reached for device on machine")
	errPublicStreamLimit = errors.New("relay: public route stream limit reached for machine")
)

// refusalOfBudget returns the refusal code of a budget error.
func refusalOfBudget(err error) string {
	switch {
	case errors.Is(err, errUserStreamLimit):
		return refuseUserStreamLimit
	case errors.Is(err, errDeviceStreamLimit):
		return refuseDeviceStreamLimit
	case errors.Is(err, errPublicStreamLimit):
		return refusePublicStreamLimit
	}
	return refuseStreamLimit
}

// clientKind separates daemons (machine key) from CLIs (device key).
type clientKind int

const (
	clientDaemon clientKind = iota + 1
	clientCLI
	clientEdge
)

// carrier is one transport session from a client, with its control stream.
type carrier struct {
	sess   transport.Session
	kind   transport.Kind
	keyID  string
	client clientKind
	// remote is the peer address the listener recorded (zero when unknown).
	remote netip.AddrPort

	// Set after a successful Hello.
	hello     *controlv1.Hello
	machineID string
	userID    string

	// policySent is the policy version the daemon named in Hello, and then the last one it was sent (policies.go).
	policyMu   sync.Mutex
	policySent uint64

	// welcomedCh is closed once Welcome has been written (or failed to be).
	welcomedCh chan struct{}

	modeWake  chan struct{} // notify the carrier watchdog to recompute its sampling mode
	meshView  atomic.Pointer[meshSubscription]
	edgeScope atomic.Pointer[edgeScope]
	ctrl      transport.Stream
	writeMu   sync.Mutex
	// welcomed is set once Welcome is the first frame on the control stream. Frames that other
	// goroutines send before that (a feed item for the machine, say) wait in held and go out right
	// after Welcome, so the daemon never reads anything before it. Guarded by writeMu.
	welcomed bool
	held     []*controlv1.Envelope
	// lastRecv is the UnixNano time of the last inbound frame, read by the watchdog.
	lastRecv atomic.Int64
	// ctrlBucket bounds the control messages the carrier sends (controllimits.go). Only controlLoop uses it.
	ctrlBucket controlBucket
	// pingNonce and pingSent are the last Ping the relay sent (UnixNano); rttNanos is the smoothed round trip, 0
	// until the first Pong.
	pingNonce atomic.Uint64
	pingSent  atomic.Int64
	rttNanos  atomic.Int64
	// closeReason is why the relay ended the carrier (goodbye_<code>, idle_timeout, drained); empty when the peer or the
	// transport ended it.
	closeReason atomic.Pointer[string]

	// draining is set on the control carrier that was replaced by a migration. Guarded by hub.mu.
	draining bool
	// bye is set once Goodbye was sent. The session then closes after goodbyeLinger, so that the
	// peer can read the reason before the transport is torn down.
	bye atomic.Bool

	closeOnce sync.Once
}

// newCarrier wraps an accepted session.
func newCarrier(sess transport.Session) *carrier {
	c := &carrier{welcomedCh: make(chan struct{}), modeWake: make(chan struct{}, 1), sess: sess, kind: sess.Kind(), keyID: sess.PeerKeyID(), remote: sess.RemoteAddr()}
	c.lastRecv.Store(time.Now().UnixNano())
	return c
}

// send writes one control frame, or holds it until Welcome has gone out. A write that blocks longer
// than writeTimeout closes the carrier.
func (c *carrier) send(env *controlv1.Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctrl == nil {
		return errors.New("relay: carrier has no control stream")
	}
	if !c.welcomed {
		c.held = append(c.held, env)
		return nil
	}
	return c.writeLocked(env)
}

// sendNow writes one frame at once, before Welcome too. It is for Goodbye, which ends a carrier that
// was never admitted, and for Welcome itself.
func (c *carrier) sendNow(env *controlv1.Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctrl == nil {
		return errors.New("relay: carrier has no control stream")
	}
	return c.writeLocked(env)
}

// welcome writes Welcome as the first frame and then the frames held while it was pending, in order.
func (c *carrier) welcome(env *controlv1.Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctrl == nil {
		return errors.New("relay: carrier has no control stream")
	}
	if err := c.writeLocked(env); err != nil {
		return err
	}
	c.welcomed = true
	for _, h := range c.held {
		if err := c.writeLocked(h); err != nil {
			return err
		}
	}
	c.held = nil
	return nil
}

// writeLocked writes one frame. The caller holds writeMu.
func (c *carrier) writeLocked(env *controlv1.Envelope) error {
	t := time.AfterFunc(writeTimeout, func() { c.close() })
	defer t.Stop()
	return writeFrame(c.ctrl, env)
}

// touch records that a frame arrived. It never waits for writers.
func (c *carrier) touch() {
	c.lastRecv.Store(time.Now().UnixNano())
}

// idleSince returns the time of the last inbound frame.
func (c *carrier) idleSince() time.Time {
	return time.Unix(0, c.lastRecv.Load())
}

// pinged records a Ping the relay sends.
func (c *carrier) pinged(nonce uint64, at time.Time) {
	c.pingSent.Store(at.UnixNano())
	c.pingNonce.Store(nonce)
}

// ponged takes a Pong and returns its round trip, smoothing the carrier's RTT (weight 1/8, as TCP does). It reports
// false for a Pong that does not answer the last Ping.
func (c *carrier) ponged(nonce uint64, at time.Time) (time.Duration, bool) {
	if nonce == 0 || nonce != c.pingNonce.Load() {
		return 0, false
	}
	sent := c.pingSent.Swap(0)
	if sent == 0 {
		return 0, false
	}
	rtt := at.Sub(time.Unix(0, sent))
	if rtt < 0 {
		return 0, false
	}
	old := c.rttNanos.Load()
	smoothed := int64(rtt)
	if old > 0 {
		smoothed = old + (int64(rtt)-old)/8
	}
	c.rttNanos.Store(max(smoothed, 1))
	return rtt, true
}

// rtt is the smoothed round trip, if a Pong arrived.
func (c *carrier) rtt() (time.Duration, bool) {
	n := c.rttNanos.Load()
	return time.Duration(n), n > 0
}

// markClose records why the relay is ending the carrier; the first reason wins.
func (c *carrier) markClose(reason string) {
	c.closeReason.CompareAndSwap(nil, &reason)
}

// close ends the session and all its streams. It is safe to call more than once.
func (c *carrier) close() {
	c.closeOnce.Do(func() { _ = c.sess.Close() })
}

// machineSession is the single logical path of one machine (PROTOCOL.md section 8.3). Carriers
// that share pathID are additional carriers. The active carrier owns the control stream.
type machineSession struct {
	id        string
	pathID    string
	active    *carrier
	carriers  map[*carrier]struct{}
	online    bool
	transport transport.Kind
	ackedRev  uint64
	commands  []pendingCommand
}

// pendingCommand is a command waiting for CommandResult.
type pendingCommand struct {
	id      string
	kind    controlv1.CommandKind
	version string
	// sentOn is the carrier the command was last sent on. A command goes out once per carrier: the
	// feed and the catch-up after Welcome can both see it, and only the first one sends it.
	sentOn *carrier
}

// hub holds the live state: machine paths, carriers and data pipes.
type hub struct {
	r *Relay

	mu               sync.Mutex
	traffic          *meshBroadcast // only while an internal map stream is watching
	machines         map[string]*machineSession
	carriers         map[*carrier]struct{}
	pipes            map[*pipe]struct{}
	streamsByMachine map[string]int
	// budgets counts the streams of each protective budget (budgetsOf names them).
	budgets map[string]int
}

func newHub(r *Relay) *hub {
	return &hub{
		r:                r,
		machines:         make(map[string]*machineSession),
		carriers:         make(map[*carrier]struct{}),
		pipes:            make(map[*pipe]struct{}),
		streamsByMachine: make(map[string]int),
		budgets:          make(map[string]int),
	}
}

// attachResult tells the caller which side effects to perform after the hub lock is released.
type attachResult struct {
	goodbye    string
	activated  bool
	superseded []*carrier
	prevCtrl   *carrier
}

// attach admits a carrier after its Hello. It checks the identity of the key, then applies the
// path rules: a new path activates, the same path with resume migrates control, the same path
// without resume is an additional carrier, and a different path replaces the old session.
func (h *hub) attach(c *carrier, hello *controlv1.Hello) attachResult {
	// A key that was just refused as unknown from this address is refused again without a lookup until its penalty ends.
	if h.r.unknownKeyBlocked(c) {
		return attachResult{goodbye: goodbyeUnknownKey}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.client == clientEdge {
		if c.edgeScope.Load() == nil {
			return attachResult{goodbye: goodbyeUnknownKey}
		}
		h.carriers[c] = struct{}{}
		return attachResult{}
	}
	if c.client == clientCLI {
		userID, reason, ok := h.r.dir.identifyDevice(c.keyID)
		if !ok {
			h.r.penalizeUnknownKey(c)
			return attachResult{goodbye: goodbyeUnknownKey}
		}
		if reason != "" {
			return attachResult{goodbye: reason}
		}
		c.userID = userID
		h.carriers[c] = struct{}{}
		return attachResult{}
	}
	id, ok := h.r.dir.identifyMachine(c.keyID)
	if !ok {
		h.r.penalizeUnknownKey(c)
		return attachResult{goodbye: goodbyeUnknownKey}
	}
	if hello.GetMachineId() != id.id {
		return attachResult{goodbye: goodbyeMachineMatch}
	}
	switch {
	case id.removed:
		return attachResult{goodbye: goodbyeRemoved}
	case id.revoked:
		return attachResult{goodbye: goodbyeRevoked}
	}
	c.machineID = id.id
	c.userID = id.owner
	h.carriers[c] = struct{}{}
	ms := h.machineLocked(id.id)
	ms.carriers[c] = struct{}{}
	pathID := hex.EncodeToString(hello.GetPathId())

	var res attachResult
	switch {
	case ms.active == nil:
		ms.pathID = pathID
		h.activateLocked(ms, c, &res)
		h.r.audit("session.open", id.id, transportName(c.kind))
	case ms.pathID == pathID && hello.GetResume():
		old := ms.active
		old.draining = true
		res.prevCtrl = old
		h.activateLocked(ms, c, &res)
		h.r.metrics.migrations.Add(1)
	case ms.pathID == pathID:
		// Additional carrier of the same path. Its control stream stays idle until it resumes.
	default:
		for other := range ms.carriers {
			if other != c {
				res.superseded = append(res.superseded, other)
			}
		}
		ms.pathID = pathID
		for _, other := range res.superseded {
			delete(ms.carriers, other)
		}
		h.activateLocked(ms, c, &res)
		res.goodbye = ""
		h.r.metrics.replacements.Add(1)
		h.r.audit("session.replaced", id.id, transportName(c.kind))
	}
	return res
}

// activateLocked makes c the active carrier and updates the presence state.
func (h *hub) activateLocked(ms *machineSession, c *carrier, res *attachResult) {
	ms.active = c
	res.activated = true
	h.setPresenceLocked(ms, true, c.kind, c.hello.GetAddrs())
	// The daemon reports its own version, OS and applied policy with a Hello report after Welcome (PROTOCOL.md 8.9).
	// The relay does not synthesize an item from the handshake Hello.
}

// setPresenceLocked records a presence transition and queues it for connect-api.
func (h *hub) setPresenceLocked(ms *machineSession, online bool, kind transport.Kind, addrs []string) {
	if ms.online == online && ms.transport == kind {
		return
	}
	ms.online = online
	ms.transport = kind
	h.r.uplink.presence(ms.id, online, string(kind), addrs, time.Now())
}

// detach removes a carrier after its session ended. If it was active, another carrier of the
// same path takes over and gets the catch-up it has not had yet, or the machine goes offline.
func (h *hub) detach(c *carrier) {
	var promoted *carrier
	h.mu.Lock()
	delete(h.carriers, c)
	if h.traffic != nil {
		delete(h.traffic.latest, c)
	}
	if c.client == clientDaemon {
		if ms, ok := h.machines[c.machineID]; ok {
			delete(ms.carriers, c)
			if ms.active == c {
				ms.active = nil
				for other := range ms.carriers {
					if !other.draining && (ms.active == nil || other.kind == transport.KindQUIC) {
						ms.active = other
					}
				}
				if ms.active != nil {
					h.setPresenceLocked(ms, true, ms.active.kind, ms.active.hello.GetAddrs())
					promoted = ms.active
				} else {
					h.setPresenceLocked(ms, false, ms.transport, nil)
					h.r.audit("session.close", ms.id, string(c.kind))
					ms.pathID = ""
				}
			}
			if len(ms.carriers) == 0 && ms.active == nil {
				ms.pathID = ""
			}
		}
	}
	h.mu.Unlock()
	h.cutPipes(func(p *pipe) bool { return p.clientCarrier == c }, "carrier_closed")
	if promoted != nil {
		go h.r.catchUpPromoted(promoted)
	}
}

// activeCarrier returns the carrier that owns the control stream of a machine, or nil.
func (h *hub) activeCarrier(machineID string) *carrier {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ms, ok := h.machines[machineID]; ok {
		return ms.active
	}
	return nil
}

// streamCarriers returns the carriers that may open a data stream toward a machine, the active
// one first.
func (h *hub) streamCarriers(machineID string) []*carrier {
	h.mu.Lock()
	defer h.mu.Unlock()
	ms, ok := h.machines[machineID]
	if !ok || ms.active == nil {
		return nil
	}
	out := []*carrier{ms.active}
	for other := range ms.carriers {
		if other != ms.active && !other.draining {
			out = append(out, other)
		}
	}
	return out
}

// isOnline reports whether a machine has an active control stream.
func (h *hub) isOnline(machineID string) bool {
	return h.activeCarrier(machineID) != nil
}

// machineLocked returns the machine session, creating it on first use.
func (h *hub) machineLocked(id string) *machineSession {
	ms, ok := h.machines[id]
	if !ok {
		ms = &machineSession{id: id, carriers: make(map[*carrier]struct{})}
		h.machines[id] = ms
	}
	return ms
}

// budget is one protective budget of a target: its key and its ceiling.
type budget struct {
	key string
	max int
	err error
}

// budgetsOf returns the budgets a data stream counts against. The machine total always applies. A public route
// stream counts against the public budget only (it has no requester user or device). Any other stream counts
// against its requester user and its requester device, when it has them.
func (h *hub) budgetsOf(p *pipe) []budget {
	cfg := h.r.cfg
	out := []budget{{key: "machine|" + p.machineID, max: cfg.MaxStreamsPerMachine, err: errStreamLimit}}
	if p.kind == controlv1.StreamHeader_KIND_HTTP_ROUTE {
		return append(out, budget{key: "public|" + p.machineID, max: cfg.MaxPublicStreamsPerMachine, err: errPublicStreamLimit})
	}
	if p.userID != "" {
		out = append(out, budget{key: "user|" + p.machineID + "|" + p.userID, max: cfg.MaxStreamsPerUserPerMachine, err: errUserStreamLimit})
	}
	if p.keyID != "" {
		out = append(out, budget{key: "device|" + p.machineID + "|" + p.keyID, max: cfg.MaxStreamsPerDevicePerMachine, err: errDeviceStreamLimit})
	}
	return out
}

// reservePipe counts a data stream toward every budget it belongs to and refuses it when one is full.
func (h *hub) reservePipe(p *pipe) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	budgets := h.budgetsOf(p)
	for _, b := range budgets {
		if h.budgetCount(b.key) >= b.max {
			return b.err
		}
	}
	for _, b := range budgets {
		h.budgets[b.key]++
	}
	h.streamsByMachine[p.machineID]++
	h.pipes[p] = struct{}{}
	return nil
}

// budgetCount is the number of streams counted against a budget key.
func (h *hub) budgetCount(key string) int { return h.budgets[key] }

// releasePipe removes a finished data stream.
func (h *hub) releasePipe(p *pipe) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.pipes[p]; !ok {
		return
	}
	delete(h.pipes, p)
	h.streamsByMachine[p.machineID]--
	if h.streamsByMachine[p.machineID] <= 0 {
		delete(h.streamsByMachine, p.machineID)
	}
	for _, b := range h.budgetsOf(p) {
		h.budgets[b.key]--
		if h.budgets[b.key] <= 0 {
			delete(h.budgets, b.key)
		}
	}
}

// cutPipes closes every pipe that matches. Matches are collected under the lock and cut outside it.
func (h *hub) cutPipes(match func(*pipe) bool, reason string) {
	h.mu.Lock()
	var victims []*pipe
	for p := range h.pipes {
		if match(p) {
			victims = append(victims, p)
		}
	}
	h.mu.Unlock()
	for _, p := range victims {
		p.cut(reason)
	}
	if len(victims) > 0 {
		h.r.metrics.cut.Add(uint64(len(victims)), metricLabel(reason))
	}
}

// dropCarriers closes every carrier that matches, sending Goodbye first.
func (h *hub) dropCarriers(match func(*carrier) bool, reason string) {
	h.mu.Lock()
	var victims []*carrier
	for c := range h.carriers {
		if match(c) {
			victims = append(victims, c)
		}
	}
	h.mu.Unlock()
	for _, c := range victims {
		h.r.goodbye(c, reason)
	}
}

// streamCounts returns the open data streams per machine and in total.
func (h *hub) streamCounts() (map[string]int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	per := make(map[string]int, len(h.streamsByMachine))
	total := 0
	for id, n := range h.streamsByMachine {
		per[id] = n
		total += n
	}
	return per, total
}

// carrierCounts returns the number of carriers per client kind.
func (h *hub) carrierCounts() (daemons, clis, online int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.carriers {
		if c.client == clientDaemon {
			daemons++
		} else {
			clis++
		}
	}
	for _, ms := range h.machines {
		if ms.active != nil {
			online++
		}
	}
	return daemons, clis, online
}

func transportName(k transport.Kind) string { return string(k) }

// browserStreams returns the number of open browser terminal streams.
func (h *hub) browserStreams() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for p := range h.pipes {
		if p.browser {
			n++
		}
	}
	return n
}

// onlineMachines returns the IDs of the machines that have an active control stream.
func (h *hub) onlineMachines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for id, ms := range h.machines {
		if ms.active != nil {
			out = append(out, id)
		}
	}
	return out
}
