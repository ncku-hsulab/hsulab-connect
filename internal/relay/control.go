package relay

import (
	"context"
	"errors"
	"io"
	"math"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Timing of the control stream.
const (
	helloTimeout    = 10 * time.Second
	goodbyeLinger   = 2 * time.Second
	idleLimit       = 3 * transport.AppPingInterval
	protoVersion    = 1
	metricsLiveMS   = 2000
	metricsIdleMS   = 60000
	drainCheckEvery = 10 * time.Second
)

// errProtocol marks a client that broke the control protocol. Its session is closed.
var errProtocol = errors.New("relay: control protocol violation")

// serveCarrier runs one accepted session: Hello and admission, then the control loop until the
// session ends. The first stream a carrier accepts is its control stream.
func (r *Relay) serveCarrier(ctx context.Context, sess transport.Session) {
	c := newCarrier(sess)
	defer func() {
		if !c.bye.Load() {
			c.close()
		}
	}()
	ctrl, err := acceptWithin(ctx, sess, helloTimeout)
	if err != nil {
		r.metrics.handshakeFail.Inc("no_control_stream")
		return
	}
	c.ctrl = ctrl
	_ = ctrl.SetDeadline(time.Now().Add(helloTimeout))
	hello, err := readHello(ctrl)
	if err != nil {
		r.metrics.handshakeFail.Inc("hello_invalid")
		r.goodbyeRaw(c, goodbyeHelloInvalid)
		return
	}
	_ = ctrl.SetDeadline(time.Time{})
	if r.shuttingDown() {
		// The relay answers Hello with a retryable refusal instead of Welcome, so that the daemon
		// retries after the hint and does not report a broken relay.
		r.metrics.handshakeFail.Inc(goodbyeNotReady)
		r.goodbyeRaw(c, goodbyeNotReady)
		return
	}
	if hello.GetProtoVersion() != protoVersion {
		r.metrics.handshakeFail.Inc(goodbyeProtoVersion)
		r.goodbyeRaw(c, goodbyeProtoVersion)
		return
	}
	c.hello = hello
	c.policySent = hello.GetPolicyVersion()
	switch hello.GetKind() {
	case controlv1.ClientKind_CLIENT_KIND_DAEMON:
		c.client = clientDaemon
	case controlv1.ClientKind_CLIENT_KIND_CLI:
		c.client = clientCLI
	case controlv1.ClientKind_CLIENT_KIND_GATEWAY, controlv1.ClientKind_CLIENT_KIND_WEB_TERMINAL:
		c.client = clientEdge
		if !r.admitEdge(ctx, c) {
			r.goodbyeRaw(c, goodbyeUnknownKey)
			return
		}
	default:
		r.goodbyeRaw(c, goodbyeHelloInvalid)
		return
	}
	res := r.hub.attach(c, hello)
	if res.goodbye != "" {
		r.metrics.handshakeFail.Inc(res.goodbye)
		r.goodbyeRaw(c, res.goodbye)
		return
	}
	defer r.hub.detach(c)
	r.welcome(c)
	close(c.welcomedCh)
	if c.client == clientEdge {
		if !r.welcomeEdge(c) {
			return
		}
	}
	if res.activated {
		r.catchUp(c)
	}
	for _, old := range res.superseded {
		r.goodbye(old, goodbyeReplaced)
	}
	if res.prevCtrl != nil {
		// Control moved to c. The old control stream is closed so that the daemon drains that
		// carrier. Its open data streams keep running.
		r.closeControl(res.prevCtrl)
	}
	r.metrics.sessionsAdmitted.Inc(c.role(), string(c.kind))
	if c.client == clientDaemon {
		r.metrics.machineSessions.Inc(c.machineID)
	}
	go r.acceptDataStreams(ctx, c)
	go r.watchCarrier(ctx, c)
	err = r.controlLoop(c)
	r.metrics.carrierCloses.Inc(c.role(), closeReason(c, err))
	r.log.Debug("control loop ended", "machine", c.machineID, "error", err.Error())
}

// role names the client kind of a carrier for metrics.
func (c *carrier) role() string {
	if c.client == clientEdge {
		return c.edgeKind()
	}
	if c.client == clientCLI {
		return "cli"
	}
	return "daemon"
}

// closeReason is why an admitted carrier's control loop ended: the reason the relay recorded, else peer_closed for a
// clean end of the stream, else transport_error.
func closeReason(c *carrier, err error) string {
	if r := c.closeReason.Load(); r != nil {
		return *r
	}
	if errors.Is(err, io.EOF) {
		return "peer_closed"
	}
	return "transport_error"
}

// acceptWithin waits for the peer to open a stream, bounded by d.
func acceptWithin(ctx context.Context, sess transport.Session, d time.Duration) (transport.Stream, error) {
	actx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	return sess.AcceptStream(actx)
}

// readHello reads the first control frame, which must be Hello.
func readHello(ctrl transport.Stream) (*controlv1.Hello, error) {
	var env controlv1.Envelope
	if err := readFrame(ctrl, &env, maxHelloBytes); err != nil {
		return nil, err
	}
	h := env.GetHello()
	if h == nil {
		return nil, errProtocol
	}
	return h, nil
}

// welcome answers Hello with the relay clock, LAN candidates and the stream ceiling.
func (r *Relay) welcome(c *carrier) {
	_ = c.welcome(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{
		ProtoVersion:  protoVersion,
		RelayTime:     timestamppb.New(time.Now()),
		LanCandidates: r.cfg.LANCandidates,
		MaxStreams:    uint32(r.cfg.MaxStreamsPerMachine), //nolint:gosec // validated to 4096 at most
	}}})
}

// catchUp sends the state a newly active daemon needs, on every Welcome including a resume: the full
// revocation list (it does not depend on Hello.revocations_seen, so feed retention cannot lose it),
// every policy version the machine does not have, routes, the owner's access view, pending commands and the
// metrics mode, then ReplayComplete.
func (r *Relay) catchUp(c *carrier) {
	id := c.machineID
	// Read before the state: what follows reflects every feed item up to it (later items may be in it too).
	feedSeq := r.dir.lastFeedSeq()
	if revs := r.dir.revocationsFor(id); len(revs) > 0 {
		items := make([]*controlv1.Revocation, 0, len(revs))
		for _, rv := range revs {
			items = append(items, revocationMsg(rv))
		}
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Revocations{Revocations: &controlv1.Revocations{
			Seq: revs[len(revs)-1].seq, Items: items,
		}}})
	}
	for _, rd := range r.dir.reductionsFor(id) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Reduction{Reduction: reductionMsg(rd)}})
	}
	for _, rm := range r.dir.pendingRemovalsFor(id, time.Now()) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_AccountRemoval{AccountRemoval: &controlv1.AccountRemovalOut{
			Document: rm.document,
		}}})
	}
	if pol, ok := r.dir.currentPolicy(id); ok {
		// The same version with another head is refused, and the daemon's PolicyResult says so.
		if h := c.hello; h.GetPolicyVersion() == pol.version && h.GetPolicyHeadHash() != pol.headHash {
			_ = c.send(policyMessage(pol))
		}
	}
	r.sendPolicies(c)
	_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_MachineSettings{MachineSettings: &controlv1.MachineSettings{
		AutoUpdate: r.dir.autoUpdateOf(id),
	}}})
	for _, rt := range r.dir.routesOf(id) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_RouteAttach{RouteAttach: &controlv1.RouteAttach{
			RouteId: rt.id, Service: rt.service, Port: rt.port,
		}}})
	}
	r.sendAccessView(c)
	// Commands the feed already sent on this carrier are not sent twice.
	_, cmds := r.hub.commandsToSend(id, c, "")
	for _, cmd := range cmds {
		_ = c.send(commandEnvelope(cmd))
	}
	r.sendMetricsMode(c, true)
	// The replay is whole (PROTOCOL.md 12.25). The AccessView above may follow on its own; it is not part of it.
	if err := c.send(&controlv1.Envelope{Body: &controlv1.Envelope_ReplayComplete{ReplayComplete: &controlv1.ReplayComplete{
		FeedSeq: feedSeq,
	}}}); err == nil {
		r.startMeshView(c)
	}
}

// catchUpPromoted catches up a carrier that took over control because the active one ended. It was admitted as an
// additional carrier, so its daemon still waits for the replay (PROTOCOL.md 12.34). The active one can end while the
// Welcome of c is still being written; the mesh view starts only after it.
func (r *Relay) catchUpPromoted(c *carrier) {
	select {
	case <-c.welcomedCh:
	case <-c.sess.Done():
		return
	}
	r.catchUp(c)
}

// The watchdog serializes transitions for a carrier. Reading both subscriptions
// here prevents a late watch cancellation from overriding a newer viewer.
func (r *Relay) sendMetricsMode(c *carrier, initial bool) {
	r.hub.mu.Lock()
	ms := r.hub.machines[c.machineID]
	active := ms != nil && ms.active == c
	mesh := r.hub.traffic != nil
	r.hub.mu.Unlock()
	if !active {
		return
	}
	live := mesh || r.meta.watching(c.machineID)
	if initial && !live {
		return
	}
	_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_MetricsMode{MetricsMode: &controlv1.MetricsMode{IntervalMs: metricsModeInterval(live), MeshWatch: mesh}}})
}

// goodbye sends Goodbye with a reason and closes the carrier.
func (r *Relay) goodbye(c *carrier, reason string) {
	r.metrics.goodbyes.Inc(reason)
	r.goodbyeRaw(c, reason)
}

// goodbyeRaw sends Goodbye without counting it, then closes the carrier.
func (r *Relay) goodbyeRaw(c *carrier, reason string) {
	c.markClose("goodbye_" + metricLabel(reason))
	if c.ctrl == nil {
		c.close()
		return
	}
	_ = c.sendNow(goodbyeEnvelope(reason, r.retryHintMS(reason, 0)))
	c.writeMu.Lock()
	_ = c.ctrl.CloseWrite()
	c.writeMu.Unlock()
	c.bye.Store(true)
	time.AfterFunc(goodbyeLinger, c.close)
}

// closeControl ends a control stream without closing the session.
func (r *Relay) closeControl(c *carrier) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctrl != nil {
		_ = c.ctrl.Close()
	}
}

// controlLoop reads frames from the control stream until it ends.
func (r *Relay) controlLoop(c *carrier) error {
	for {
		var env controlv1.Envelope
		if err := readFrame(c.ctrl, &env, maxFrameBytes); err != nil {
			return err
		}
		c.touch()
		typ := controlType(&env)
		r.metrics.controlMessages.Inc(typ)
		if !c.ctrlBucket.take(time.Now()) {
			r.metrics.controlThrottled.Inc(typ)
			r.metrics.limitDrops.Inc(limitControlRate)
			continue
		}
		if err := r.dispatchControl(c, &env); err != nil {
			return err
		}
	}
}

// watchCarrier closes a carrier that stopped sending frames, and closes a draining control carrier
// once none of its streams are left.
func (r *Relay) watchCarrier(ctx context.Context, c *carrier) {
	t := time.NewTicker(drainCheckEvery)
	defer t.Stop()
	ping := time.NewTicker(transport.AppPingInterval)
	defer ping.Stop()
	var nonce uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.sess.Done():
			return
		case <-c.modeWake:
			r.sendMetricsMode(c, false)
		case <-ping.C:
			nonce++
			c.pinged(nonce, time.Now())
			_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: nonce}}})
		case <-t.C:
			if time.Since(c.idleSince()) > idleLimit {
				r.log.Debug("carrier idle, closing", "machine", c.machineID, "transport", string(c.kind))
				c.markClose("idle_timeout")
				c.close()
				return
			}
			if r.hub.drained(c) {
				c.markClose("drained")
				c.close()
				return
			}
		}
	}
}

// dispatchControl handles one message from a client's control stream.
func (r *Relay) dispatchControl(c *carrier, env *controlv1.Envelope) error {
	switch body := env.GetBody().(type) {
	case *controlv1.Envelope_Ping:
		return c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: body.Ping.GetNonce()}}})
	case *controlv1.Envelope_Pong:
		if rtt, ok := c.ponged(body.Pong.GetNonce(), time.Now()); ok {
			r.metrics.controlRTT.Observe(rtt.Seconds(), string(c.kind))
		}
		return nil
	case *controlv1.Envelope_Hello:
		// After the handshake a daemon's Hello is its startup report (PROTOCOL.md 8.9). A CLI may not send one.
		if c.client != clientDaemon {
			return errProtocol
		}
		r.handleReport(c, env)
		return nil
	}
	if c.client != clientDaemon {
		// CLI and edge sessions only open data streams and keep the control stream alive.
		return nil
	}
	switch body := env.GetBody().(type) {
	case *controlv1.Envelope_Ack:
		r.hub.setAckedRevision(c.machineID, body.Ack.GetSeq())
	case *controlv1.Envelope_HostKeys:
		r.handleHostKeys(c, body.HostKeys)
	case *controlv1.Envelope_Inventory, *controlv1.Envelope_Metrics, *controlv1.Envelope_LocalAccounts,
		*controlv1.Envelope_RouteState, *controlv1.Envelope_SshdStatus,
		*controlv1.Envelope_CommandResult, *controlv1.Envelope_PolicyResult, *controlv1.Envelope_AccountRemovalResult,
		*controlv1.Envelope_AccountCreateResult:
		r.handleReport(c, env)
	case *controlv1.Envelope_GrantNoticeOut:
		r.handleGrantNotice(c, body.GrantNoticeOut)
	case *controlv1.Envelope_AccessViewRequest:
		r.sendAccessView(c)
	case *controlv1.Envelope_DirectoryProofRequest:
		r.serveDirectoryProof(c)
	default:
		r.log.Warn("unexpected control message from daemon", "machine", c.machineID)
		return errProtocol
	}
	return nil
}

// sampleFromProto converts a Metrics message into a stored sample.
func sampleFromProto(m *controlv1.Metrics) sample {
	s := sample{
		CPUPercent: m.GetCpuPercent(), MemoryUsedBytes: m.GetMemoryUsedBytes(),
		NetworkRxBytesPerSec: m.GetNetworkRxBytesPerSec(), NetworkTxBytesPerSec: m.GetNetworkTxBytesPerSec(),
	}
	for _, g := range m.GetGpus() {
		if len(s.GPUs) == maxSampleGPUs {
			break
		}
		u := gpuUsage{
			MemoryUsedBytes:    g.GetMemoryUsedBytes(),
			UtilizationPercent: finite(g.UtilizationPercent),
			TemperatureCelsius: finite(g.TemperatureCelsius),
			PowerWatts:         finite(g.PowerWatts),
			PowerLimitWatts:    finite(g.PowerLimitWatts),
			SMClockMHz:         copyOf(g.SmClockMhz),
		}
		s.GPUs = append(s.GPUs, u)
	}
	for _, d := range m.GetDisks() {
		if len(s.Disks) == maxSampleDisks {
			break
		}
		mount := d.GetMount()
		if mount == "" || len(mount) > maxDiskMount || !utf8.ValidString(mount) {
			continue
		}
		s.Disks = append(s.Disks, diskUsage{Mount: mount, UsedBytes: d.GetUsedBytes()})
	}
	s.Load1, s.Load5, s.Load15 = finite(m.Load1), finite(m.Load5), finite(m.Load15)
	s.SwapUsedBytes, s.SwapTotalBytes = copyOf(m.SwapUsedBytes), copyOf(m.SwapTotalBytes)
	s.MemoryCacheBytes = copyOf(m.MemoryCacheBytes)
	for _, i := range m.GetInterfaces() {
		if len(s.Interfaces) == maxSampleInterfaces {
			break
		}
		rx, tx := finite(&i.RxBytesPerSec), finite(&i.TxBytesPerSec)
		name := i.GetName()
		if name == "" || len(name) > maxInterfaceName || !utf8.ValidString(name) || rx == nil || tx == nil {
			continue
		}
		s.Interfaces = append(s.Interfaces, interfaceUsage{Name: name, RxBytesPerSec: *rx, TxBytesPerSec: *tx})
	}
	return s
}

// sampleOverflow reports whether a sample has more GPUs, disks or interfaces than a stored sample keeps (audit F3).
func sampleOverflow(m *controlv1.Metrics) bool {
	return len(m.GetGpus()) > maxSampleGPUs || len(m.GetDisks()) > maxSampleDisks || len(m.GetInterfaces()) > maxSampleInterfaces
}

// finite copies a reported reading, dropping one that is not a finite, non-negative number: the
// stored sample must always encode as JSON (NaN does not), and no reading here is negative.
func finite(v *float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return nil
	}
	c := *v
	return &c
}

// copyOf copies an optional integer so the sample does not keep the protobuf message alive.
func copyOf[T any](v *T) *T {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func boolLabel(b bool) string {
	if b {
		return "ok"
	}
	return "rejected"
}

func nowString() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

// penalizeUnknownKey blocks a key the relay does not know from its source address, with backoff (PROTOCOL.md 12.1a,
// 12.21). Other keys behind the same address (a shared NAT) are not affected. The daemon or CLI gets
// Goodbye{unknown_key} from attach.
func (r *Relay) penalizeUnknownKey(c *carrier) {
	if c.remote.IsValid() {
		r.adm.FailedKey(c.remote.Addr(), c.keyID)
	}
}

// unknownKeyBlocked reports whether c's key is under an unknown-key penalty from its source address.
func (r *Relay) unknownKeyBlocked(c *carrier) bool {
	return c.remote.IsValid() && r.adm.KeyBlocked(c.remote.Addr(), c.keyID)
}
