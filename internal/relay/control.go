package relay

import (
	"context"
	"encoding/base64"
	"errors"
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
	c.client = clientDaemon
	if hello.GetKind() == controlv1.ClientKind_CLIENT_KIND_CLI {
		c.client = clientCLI
	}
	res := r.hub.attach(c, hello)
	if res.goodbye != "" {
		r.metrics.handshakeFail.Inc(res.goodbye)
		r.goodbyeRaw(c, res.goodbye)
		return
	}
	defer r.hub.detach(c)
	r.welcome(c)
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
	r.metrics.sessionsAdmitted.Inc(string(c.kind))
	go r.acceptDataStreams(ctx, c)
	go r.watchCarrier(ctx, c)
	err = r.controlLoop(c)
	r.log.Debug("control loop ended", "machine", c.machineID, "error", err.Error())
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
	if err := readFrame(ctrl, &env); err != nil {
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
// the current policy when it differs, routes, the owner's access view, pending commands and the
// metrics mode.
func (r *Relay) catchUp(c *carrier) {
	id := c.machineID
	// The administrator roster comes first, so a daemon can verify the revocations and versions that follow.
	if versions, ok := r.dir.rosterChain(); ok {
		_ = c.send(rosterEnvelope(versions))
	}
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
	if doc, ok := r.dir.portalPinOf(id); ok {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_PortalKeyPin{PortalKeyPin: &controlv1.PortalKeyPin{Document: doc}}})
	}
	if pol, ok := r.dir.currentPolicy(id); ok {
		h := c.hello
		if h.GetPolicyVersion() < pol.version || (h.GetPolicyVersion() == pol.version && h.GetPolicyHeadHash() != pol.headHash) {
			_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Policy{Policy: &controlv1.Policy{Envelope: pol.envelope}}})
		}
	}
	_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_MachineSettings{MachineSettings: &controlv1.MachineSettings{
		AutoUpdate: r.dir.autoUpdateOf(id),
	}}})
	for _, rt := range r.dir.routesOf(id) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_RouteAttach{RouteAttach: &controlv1.RouteAttach{
			RouteId: rt.id, Service: rt.service, Port: rt.port,
		}}})
	}
	if view := r.dir.accessViewOf(c.userID); view != nil {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_AccessView{AccessView: view}})
	}
	for _, cmd := range r.hub.pendingCommands(id) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Command{Command: &controlv1.Command{
			Id: cmd.id, Kind: cmd.kind, Version: cmd.version,
		}}})
	}
	if r.meta.watching(id) {
		_ = c.send(metricsModeEnvelope(metricsLiveMS))
	}
}

// metricsModeEnvelope builds a MetricsMode message.
func metricsModeEnvelope(intervalMS uint32) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_MetricsMode{MetricsMode: &controlv1.MetricsMode{IntervalMs: intervalMS}}}
}

// goodbye sends Goodbye with a reason and closes the carrier.
func (r *Relay) goodbye(c *carrier, reason string) {
	r.metrics.goodbyes.Inc(reason)
	r.goodbyeRaw(c, reason)
}

// goodbyeRaw sends Goodbye without counting it, then closes the carrier.
func (r *Relay) goodbyeRaw(c *carrier, reason string) {
	if c.ctrl == nil {
		c.close()
		return
	}
	_ = c.sendNow(goodbyeEnvelope(reason))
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
		if err := readFrame(c.ctrl, &env); err != nil {
			return err
		}
		c.touch()
		r.metrics.controlMessages.Inc(controlType(&env))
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
		case <-ping.C:
			nonce++
			_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: nonce}}})
		case <-t.C:
			if time.Since(c.idleSince()) > idleLimit {
				r.log.Debug("carrier idle, closing", "machine", c.machineID, "transport", string(c.kind))
				c.close()
				return
			}
			if r.hub.drained(c) {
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
		return nil
	case *controlv1.Envelope_Hello:
		return errProtocol
	}
	if c.client == clientCLI {
		// CLI sessions only open data streams and keep the control stream alive.
		return nil
	}
	switch body := env.GetBody().(type) {
	case *controlv1.Envelope_Ack:
		r.hub.setAckedRevision(c.machineID, body.Ack.GetSeq())
	case *controlv1.Envelope_Inventory:
		r.handleInventory(c, body.Inventory)
	case *controlv1.Envelope_Metrics:
		r.metrics.samples.Inc()
		r.meta.ingest(c.machineID, sampleFromProto(body.Metrics), time.Now())
	case *controlv1.Envelope_LocalAccounts:
		r.reportLocalAccounts(c.machineID, body.LocalAccounts)
	case *controlv1.Envelope_RouteState:
		r.reportRouteState(c.machineID, body.RouteState)
	case *controlv1.Envelope_DirectoryStatus:
		r.reportDirectoryStatus(c.machineID, body.DirectoryStatus)
	case *controlv1.Envelope_HostKeys:
		r.handleHostKeys(c, body.HostKeys)
	case *controlv1.Envelope_SshdStatus:
		r.reportSshdStatus(c.machineID, body.SshdStatus)
	case *controlv1.Envelope_CommandResult:
		r.hub.finishCommand(c.machineID, body.CommandResult.GetId())
		r.uplink.report(map[string]any{
			"type": "command_result", "machineId": c.machineID, "commandId": body.CommandResult.GetId(),
			"ok": body.CommandResult.GetOk(), "errorCode": body.CommandResult.GetErrorCode(), "at": nowString(),
		})
	case *controlv1.Envelope_PolicyResult:
		r.metrics.policyResults.Inc(boolLabel(body.PolicyResult.GetOk()))
		r.uplink.report(map[string]any{
			"type": "policy_result", "machineId": c.machineID, "version": body.PolicyResult.GetVersion(),
			"ok": body.PolicyResult.GetOk(), "errorCode": body.PolicyResult.GetErrorCode(), "at": nowString(),
		})
	case *controlv1.Envelope_MachineReport:
		// A signed report: the bytes are forwarded verbatim (base64, so no JSON re-encoding changes them). Connect verifies
		// the signature against the pinned machine key.
		r.uplink.report(map[string]any{
			"type": "machine_report", "machineId": c.machineID,
			"reportBase64": base64.StdEncoding.EncodeToString(body.MachineReport),
		})
	case *controlv1.Envelope_GrantNoticeOut:
		r.handleGrantNotice(c, body.GrantNoticeOut)
	case *controlv1.Envelope_AccountRemovalResult:
		// Any result is terminal: the daemon has either removed the accounts or refused the document.
		res := body.AccountRemovalResult
		r.dir.dropPendingRemoval(c.machineID, res.GetRemovalId())
		r.uplink.report(map[string]any{
			"type": "account_removal_result", "machineId": c.machineID, "removalId": res.GetRemovalId(),
			"ok": res.GetOk(), "errorCode": res.GetCode(), "at": nowString(),
		})
	case *controlv1.Envelope_AccountCreateResult:
		res := body.AccountCreateResult
		r.uplink.report(map[string]any{
			"type": "account_create_result", "machineId": c.machineID, "confirmationId": res.GetConfirmationId(),
			"ok": res.GetOk(), "errorCode": res.GetCode(), "at": nowString(),
		})
	case *controlv1.Envelope_AccessViewRequest:
		if view := r.dir.accessViewOf(c.userID); view != nil {
			return c.send(&controlv1.Envelope{Body: &controlv1.Envelope_AccessView{AccessView: view}})
		}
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
		s.Disks = append(s.Disks, diskUsage{Mount: d.GetMount(), UsedBytes: d.GetUsedBytes()})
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

// penalizeUnknownKey applies the failed-mTLS penalty to a source address whose valid TLS handshake
// presented a key the relay does not know (PROTOCOL.md 12.1a, unknown keys). The daemon or CLI gets
// Goodbye{unknown_key} from attach; this only blocks the address for the penalty duration.
func (r *Relay) penalizeUnknownKey(c *carrier) {
	if c.remote.IsValid() {
		r.adm.Failed(c.remote.Addr())
	}
}
