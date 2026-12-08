package relay

import (
	"context"
	"errors"
	"io"
	"sync"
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

// errNoTarget is returned when no carrier of the target machine can open a stream.
var errNoTarget = errors.New("relay: no carrier can open a stream to the target")

// pipe is one data stream spliced between a requester and a target. The relay never reads the
// bytes of FORWARD, SSH and UDP pipes: they are Noise between the endpoints.
type pipe struct {
	machineID     string
	clientCarrier *carrier // nil for HTTP_ROUTE requests from Traefik
	targetCarrier *carrier
	userID        string
	keyID         string
	grantID       string
	routeID       string
	service       string
	kind          controlv1.StreamHeader_Kind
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
// keep waiting on, so a cut completes within the revocation budget.
func (p *pipe) cut(string) {
	p.mu.Lock()
	if p.cutDone {
		p.mu.Unlock()
		return
	}
	p.cutDone = true
	t := p.target
	p.mu.Unlock()
	now := time.Now()
	_ = p.client.SetDeadline(now)
	_ = p.client.Close()
	if t != nil {
		_ = t.SetDeadline(now)
		_ = t.Close()
	}
}

// acceptDataStreams accepts streams a client opens toward the relay: requests for a target.
func (r *Relay) acceptDataStreams(ctx context.Context, c *carrier) {
	for {
		s, err := c.sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		go r.handleClientStream(c, s)
	}
}

// handleClientStream reads the StreamHeader of a client request and opens the target stream.
func (r *Relay) handleClientStream(c *carrier, s transport.Stream) {
	_ = s.SetDeadline(time.Now().Add(helloTimeout))
	var h controlv1.StreamHeader
	if err := readFrame(s, &h); err != nil {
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
	if kind != controlv1.StreamHeader_KIND_FORWARD && kind != controlv1.StreamHeader_KIND_SSH && kind != controlv1.StreamHeader_KIND_UDP {
		r.refuseClose(client, refuseKind)
		return
	}
	machineID := h.GetTargetMachineId()
	// A lab machine acts as no person: the feed gives it no owner, so its daemon cannot open forwards or
	// SSH to other machines as the administrator who enrolled it (2026-12-08).
	if c.userID == "" {
		r.refuseClose(client, refuseNoRequester)
		return
	}
	if reason := r.checkRequest(c, machineID, h.GetService(), h.GetGrantId(), kind); reason != "" {
		r.refuseClose(client, reason)
		return
	}
	p := &pipe{
		machineID:     machineID,
		clientCarrier: c,
		userID:        c.userID,
		keyID:         c.keyID,
		grantID:       h.GetGrantId(),
		service:       h.GetService(),
		kind:          kind,
		client:        client,
		sessionID:     uuid.NewString(),
	}
	target := &controlv1.StreamHeader{
		Kind:      kind,
		Service:   h.GetService(),
		Port:      h.GetPort(),
		GrantId:   h.GetGrantId(),
		Requester: &controlv1.Requester{UserId: c.userID, DeviceKeyId: c.keyID},
	}
	r.startPipe(context.Background(), p, target, refuseTargetOpen)
}

// checkRequest returns a refusal code, or "" when the request may proceed to the target.
func (r *Relay) checkRequest(c *carrier, machineID, service, grantID string, kind controlv1.StreamHeader_Kind) string {
	if reason := r.dir.requesterReason(c.keyID, c.userID); reason != "" {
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
	if kind != controlv1.StreamHeader_KIND_SSH && !ts.hasSvc {
		return refuseServiceUnknown
	}
	return ""
}

// startPipe reserves the stream slot for p, opens the target stream with header and runs the
// splice until either side ends. client is closed on any failure before the splice starts.
func (r *Relay) startPipe(ctx context.Context, p *pipe, header *controlv1.StreamHeader, openFailCode string) {
	if err := r.hub.reservePipe(p); err != nil {
		r.refuse(refusalOfBudget(err))
		p.cut("limit")
		return
	}
	t, tc, err := r.openTarget(ctx, p.machineID, header)
	if err != nil {
		r.hub.releasePipe(p)
		r.refuse(openFailCode)
		p.cut("open_failed")
		return
	}
	p.targetCarrier = tc
	if !p.setTarget(t) {
		_ = t.Close()
		r.hub.releasePipe(p)
		return
	}
	r.metrics.opened.Inc(p.kind.String())
	r.runPipe(p)
}

// openTarget opens a stream to the target machine and writes the header. Carriers are tried in
// order, active control carrier first.
func (r *Relay) openTarget(ctx context.Context, machineID string, header *controlv1.StreamHeader) (transport.Stream, *carrier, error) {
	for _, tc := range r.hub.streamCarriers(machineID) {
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

// runPipe copies both directions until both sides end. A half-close on one side closes the write
// side of the other, as TCP does.
func (r *Relay) runPipe(p *pipe) {
	t := p.target
	p.startedAt = time.Now()
	var reqToTarget, targetToReq uint64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, err := copyStream(t, p.client)
		reqToTarget = nonNegative(n)
		r.metrics.bytes.Add("requester_to_target", reqToTarget)
		if err != nil {
			// The requester reset. Nothing can be delivered any more, so the stream ends now.
			p.cut("requester_reset")
			return
		}
		closeWrite(t)
	}()
	go func() {
		defer wg.Done()
		n, _ := copyStream(p.client, t)
		targetToReq = nonNegative(n)
		r.metrics.bytes.Add("target_to_requester", targetToReq)
		// The target closed or reset. Everything it sent is already written to the requester, so the
		// requester gets its FIN and the stream ends in both directions at once, rather than waiting
		// for the requester to close (PROTOCOL.md 12.1a, disable_ssh latency).
		closeWrite(p.client)
		p.cut("target_closed")
	}()
	wg.Wait()
	r.hub.releasePipe(p)
	p.cut("done")
	r.reportSession(p, reqToTarget, targetToReq, time.Now())
}

// refuse counts a refused stream.
func (r *Relay) refuse(code string) {
	r.metrics.refused.Inc(code)
}

// refuseClose counts a refused stream and closes it without data.
func (r *Relay) refuseClose(s endpoint, code string) {
	r.refuse(code)
	_ = s.Close()
}

// pooled 32 KiB copy buffers keep the splice allocation-free on the hot path.
var copyBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

// copyStream copies src to dst with a pooled buffer.
func copyStream(dst io.Writer, src io.Reader) (int64, error) {
	bp := copyBuffers.Get().(*[]byte) //nolint:forcetypeassert // the pool only holds *[]byte
	defer copyBuffers.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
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
