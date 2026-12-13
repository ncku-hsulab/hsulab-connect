package relay

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// endpoint is one side of a pipe: a transport stream, or the TCP connection from Traefik.
type endpoint interface {
	io.ReadWriteCloser
	CloseWrite() error
	SetDeadline(t time.Time) error
}

// Refusal codes for streams that the relay closes without data (stable, logged and counted).
const (
	refuseHeader            = "header_invalid"
	refuseKind              = "kind_not_allowed"
	refuseRevokedKey        = "requester_revoked"
	refuseNoRequester       = "no_requester"
	refuseGrantRevoked      = "grant_revoked"
	refuseTargetUnknown     = "target_unknown"
	refuseTargetOffline     = "target_offline"
	refuseServiceUnknown    = "service_unknown"
	refuseStreamLimit       = "stream_limit"
	refuseUserStreamLimit   = "user_stream_limit"
	refuseDeviceStreamLimit = "device_stream_limit"
	refusePublicStreamLimit = "public_stream_limit"
	refuseTargetOpen        = "target_open_failed"
)

// Cut reasons of a pipe that ended normally. Any other reason (a refusal code or a Goodbye reason) tells a
// browser requester why its stream ended (see browserStream).
const (
	cutDone           = "done"
	cutTargetClosed   = "target_closed"
	cutRequesterReset = "requester_reset"
)

// reasonCloser is a requester endpoint that can tell its peer why it is closed: a browser WebSocket closes
// with a code and reason. Transport streams have no such channel and are just closed.
type reasonCloser interface {
	closeWithReason(reason string)
}

// errNoTarget is returned when no carrier of the target machine can open a stream.
var errNoTarget = errors.New("relay: no carrier can open a stream to the target")

// pipe is one data stream spliced between a requester and a target. The relay never reads the
// payloads of FORWARD, SSH, UDP or MESH pipes. The endpoints own their framing and encryption.
type pipe struct {
	machineID     string
	clientCarrier *carrier // nil for HTTP_ROUTE requests from Traefik
	targetCarrier *carrier
	userID        string
	keyID         string
	grantID       string
	// account is the SSH login account the tunnel is bound to (StreamHeader.ssh_account), empty when unbound.
	account string
	routeID string
	service string
	kind    controlv1.StreamHeader_Kind
	// browser marks a stream from the relay's browser endpoint (PROTOCOL.md 12.8): it is audited and counted
	// with transport "browser".
	browser bool
	// sourceIP is the client address of a browser stream, for its audit events.
	sourceIP string
	// sessionID names the pipe in its session report. startedAt is set when the splice starts.
	sessionID string
	startedAt time.Time

	client endpoint

	mu      sync.Mutex
	target  endpoint
	cutDone bool
}

// setTarget records the target stream. It returns false when the pipe was already cut.
func (p *pipe) setTarget(t endpoint) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cutDone {
		return false
	}
	p.target = t
	return true
}

// cut ends both sides at once. Deadlines unblock reads and writes that yamux would otherwise
// keep waiting on, so a cut completes within the revocation budget. A requester that can carry a
// reason (a browser) is told reason first.
func (p *pipe) cut(reason string) {
	p.mu.Lock()
	if p.cutDone {
		p.mu.Unlock()
		return
	}
	p.cutDone = true
	t := p.target
	p.mu.Unlock()
	if rc, ok := p.client.(reasonCloser); ok {
		rc.closeWithReason(reason)
	}
	now := time.Now()
	_ = p.client.SetDeadline(now)
	_ = p.client.Close()
	if t != nil {
		_ = t.SetDeadline(now)
		_ = t.Close()
	}
}

// maxPendingHeaders bounds the streams of one carrier whose StreamHeader has not arrived yet (audit F1). Spliced
// streams are bounded by the stream budgets; this bounds the goroutines and buffers before a header is read.
const maxPendingHeaders = 64

// acceptDataStreams accepts streams a client opens toward the relay: requests for a target.
func (r *Relay) acceptDataStreams(ctx context.Context, c *carrier) {
	pending := make(chan struct{}, maxPendingHeaders)
	for {
		s, err := c.sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case pending <- struct{}{}:
		default:
			r.metrics.limitDrops.Inc(limitPendingHeaders)
			r.refuse(refuseHeader)
			_ = s.Close()
			continue
		}
		go func() {
			r.handleClientStream(c, s, func() { <-pending })
		}()
	}
}

// handleClientStream reads the StreamHeader of a client request and opens the target stream. headerRead releases the
// stream's pending-header slot once the header is in or the read failed.
func (r *Relay) handleClientStream(c *carrier, s transport.Stream, headerRead func()) {
	_ = s.SetDeadline(time.Now().Add(helloTimeout))
	var h controlv1.StreamHeader
	err := readFrame(s, &h, maxHeaderBytes)
	headerRead()
	if err != nil {
		r.refuse(refuseHeader)
		_ = s.Close()
		return
	}
	_ = s.SetDeadline(time.Time{})
	r.openClientRequest(c, s, &h)
}

// openClientRequest applies the coarse checks and, if they pass, splices the stream to the target.
// The target daemon is the authority on grants; the relay only checks that the request is
// not already known to be revoked or aimed at something that does not exist.
func (r *Relay) openClientRequest(c *carrier, client transport.Stream, h *controlv1.StreamHeader) {
	kind := h.GetKind()
	machineID := h.GetTargetMachineId()
	switch kind {
	case controlv1.StreamHeader_KIND_MESH:
		if h.GetRouteId() != "" || h.GetService() != "" || h.GetPort() != 0 || h.GetSshAccount() != "" {
			r.refuseClose(client, refuseHeader)
			return
		}
		if machineID == "" || machineID == c.machineID {
			r.refuseClose(client, refuseTargetUnknown)
			return
		}
		if !c.edgeAllows(machineID, h.GetGrantId()) && (c.client != clientDaemon || c.hello.GetKind() != controlv1.ClientKind_CLIENT_KIND_DAEMON) {
			r.refuseClose(client, refuseNoRequester)
			return
		}
	case controlv1.StreamHeader_KIND_FORWARD, controlv1.StreamHeader_KIND_SSH, controlv1.StreamHeader_KIND_UDP:
		// A lab machine acts as no person. Only MESH can use the machine identity alone.
		if c.userID == "" {
			r.refuseClose(client, refuseNoRequester)
			return
		}
		if reason := r.checkRequest(c.keyID, c.userID, machineID, h.GetService(), h.GetGrantId(), kind); reason != "" {
			r.refuseClose(client, reason)
			return
		}
	default:
		r.refuseClose(client, refuseKind)
		return
	}
	p := &pipe{
		machineID:     machineID,
		clientCarrier: c,
		userID:        c.userID,
		keyID:         c.keyID,
		grantID:       h.GetGrantId(),
		account:       h.GetSshAccount(),
		service:       h.GetService(),
		kind:          kind,
		client:        client,
		sessionID:     uuid.NewString(),
	}
	r.startPipe(context.Background(), p, targetHeader(h, c.userID, c.keyID), refuseTargetOpen)
}

// targetHeader is the header the target receives: the request's fields, the requester the relay
// authenticated, and no target_machine_id. The Noise prologue binds exactly these fields, the SSH login
// account included (PROTOCOL.md 12.28).
func targetHeader(h *controlv1.StreamHeader, userID, keyID string) *controlv1.StreamHeader {
	return &controlv1.StreamHeader{
		Kind:       h.GetKind(),
		Service:    h.GetService(),
		Port:       h.GetPort(),
		GrantId:    h.GetGrantId(),
		Requester:  &controlv1.Requester{UserId: userID, DeviceKeyId: keyID},
		SshAccount: h.GetSshAccount(),
	}
}

// checkRequest returns a refusal code, or "" when the request of requester (keyID, userID) may proceed
// to the target.
func (r *Relay) checkRequest(keyID, userID, machineID, service, grantID string, kind controlv1.StreamHeader_Kind) string {
	if reason := r.dir.requesterReason(keyID, userID); reason != "" {
		return refuseRevokedKey
	}
	if grantID != "" && r.dir.grantRevoked(grantID) {
		return refuseGrantRevoked
	}
	ts := r.dir.target(machineID, service)
	if !ts.known || ts.removed {
		return refuseTargetUnknown
	}
	if !r.hub.isOnline(machineID) {
		return refuseTargetOffline
	}
	if kind != controlv1.StreamHeader_KIND_SSH && kind != controlv1.StreamHeader_KIND_MESH && !ts.hasSvc {
		return refuseServiceUnknown
	}
	return ""
}

// A long-lived carrier can outlast a directory update or a change of owner.
func (r *Relay) currentMeshCarrier(c *carrier) bool {
	id, ok := r.dir.identifyMachine(c.keyID)
	return ok && !id.removed && !id.revoked && id.id == c.machineID && id.owner == c.userID &&
		c.client == clientDaemon && c.hello.GetKind() == controlv1.ClientKind_CLIENT_KIND_DAEMON
}

// startPipe reserves the stream slot for p, opens the target stream with header and runs the
// splice until either side ends. client is closed on any failure before the splice starts.
func (r *Relay) startPipe(ctx context.Context, p *pipe, header *controlv1.StreamHeader, openFailCode string) {
	if err := r.hub.reservePipe(p); err != nil {
		code := refusalOfBudget(err)
		r.refusePipe(p, code)
		p.cut(code)
		return
	}
	// Check after registration so a concurrent revocation either fails this check or cuts the pipe.
	if p.kind == controlv1.StreamHeader_KIND_MESH {
		reason := r.checkRequest(p.keyID, p.userID, p.machineID, "", p.grantID, p.kind)
		if !p.clientCarrier.edgeAllows(p.machineID, p.grantID) && !r.currentMeshCarrier(p.clientCarrier) {
			reason = refuseRevokedKey
		}
		if reason != "" {
			r.hub.releasePipe(p)
			r.refusePipe(p, reason)
			p.cut(reason)
			return
		}
	}
	t, tc, err := r.openTarget(ctx, p.machineID, header)
	if err != nil {
		r.hub.releasePipe(p)
		r.refusePipe(p, openFailCode)
		p.cut(openFailCode)
		return
	}
	p.targetCarrier = tc
	if !p.setTarget(t) {
		_ = t.Close()
		r.hub.releasePipe(p)
		return
	}
	r.countPipeOpened(p)
	if p.browser {
		r.browserOpened(p)
	}
	r.runPipe(p)
}

func (r *Relay) countPipeOpened(p *pipe) {
	kind := p.kind.String()
	r.metrics.opened.Inc(kind)
	r.metrics.userOpened.Inc(p.machineID, p.userID, p.routeID, kind)
}

// openTarget opens a stream to the target machine and writes the header. Carriers are tried in
// order, active control carrier first.
func (r *Relay) openTarget(ctx context.Context, machineID string, header *controlv1.StreamHeader) (transport.Stream, *carrier, error) {
	for _, tc := range r.hub.streamCarriers(machineID) {
		if header.GetKind() == controlv1.StreamHeader_KIND_MESH && !r.currentMeshCarrier(tc) {
			continue
		}
		octx, cancel := context.WithTimeout(ctx, helloTimeout)
		s, err := tc.sess.OpenStream(octx)
		cancel()
		if err != nil {
			continue
		}
		_ = s.SetDeadline(time.Now().Add(helloTimeout))
		if err := writeFrame(s, header); err != nil {
			_ = s.Close()
			continue
		}
		_ = s.SetDeadline(time.Time{})
		return s, tc, nil
	}
	return nil, nil, errNoTarget
}

// runPipe preserves requester half-close for TCP. Mesh datagrams require a live duplex stream.
func (r *Relay) runPipe(p *pipe) {
	t := p.target
	p.startedAt = time.Now()
	var reqToTarget, targetToReq uint64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, err := r.copyPipeDirection(p, t, p.client, "requester_to_target")
		reqToTarget = nonNegative(n)
		if err != nil {
			// The requester reset. Nothing can be delivered any more, so the stream ends now.
			p.cut(cutRequesterReset)
			return
		}
		if p.kind == controlv1.StreamHeader_KIND_MESH {
			p.cut(cutDone)
			return
		}
		closeWrite(t)
	}()
	go func() {
		defer wg.Done()
		n, _ := r.copyPipeDirection(p, p.client, t, "target_to_requester")
		targetToReq = nonNegative(n)
		// The target closed or reset. Everything it sent is already written to the requester, so the
		// requester gets its FIN and the stream ends in both directions at once, rather than waiting
		// for the requester to close (PROTOCOL.md 12.1a, disable_ssh latency).
		closeWrite(p.client)
		p.cut(cutTargetClosed)
	}()
	wg.Wait()
	r.hub.releasePipe(p)
	r.metrics.streamDuration.Observe(time.Since(p.startedAt).Seconds(), p.kind.String())
	p.cut(cutDone)
	r.reportSession(p, reqToTarget, targetToReq, time.Now())
}

// refuse counts a refused stream.
func (r *Relay) refuse(code string) {
	r.metrics.refused.Inc(code)
}

// refusePipe counts a refused pipe, under its transport too when it came from a browser.
func (r *Relay) refusePipe(p *pipe, code string) {
	r.refuse(code)
	if p.browser {
		r.metrics.browserStreams.Inc(code)
	}
}

// refuseClose counts a refused stream and closes it without data. A browser is told the code.
func (r *Relay) refuseClose(s endpoint, code string) {
	r.refuse(code)
	if rc, ok := s.(reasonCloser); ok {
		rc.closeWithReason(code)
		return
	}
	_ = s.Close()
}

// pooled 32 KiB copy buffers keep the splice allocation-free on the hot path.
var copyBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

// copyPipeDirection counts bytes as each write completes and returns the same total for the session report.
func (r *Relay) copyPipeDirection(p *pipe, dst io.Writer, src io.Reader, direction string) (int64, error) {
	counted := trafficWriter{
		dst:       dst,
		aggregate: r.metrics.bytes.Series(direction),
		user:      r.metrics.userBytes.Series(p.machineID, p.userID, p.routeID, direction),
	}
	bp := copyBuffers.Get().(*[]byte) //nolint:forcetypeassert // the pool only holds *[]byte
	defer copyBuffers.Put(bp)
	return io.CopyBuffer(counted, struct{ io.Reader }{src}, *bp)
}

type trafficWriter struct {
	dst             io.Writer
	aggregate, user *atomic.Uint64
}

func (w trafficWriter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	w.aggregate.Add(nonNegative(int64(n)))
	w.user.Add(nonNegative(int64(n)))
	return n, err
}

// nonNegative converts a byte count. io.Copy never reports a negative count, so the clamp only
// satisfies the conversion checks.
func nonNegative(n int64) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// closeWriter is implemented by TCP connections and transport streams.
type closeWriter interface {
	CloseWrite() error
}

// closeWrite half-closes a stream, falling back to Close.
func closeWrite(x io.Closer) {
	if cw, ok := x.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = x.Close()
}
