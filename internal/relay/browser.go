package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Browser endpoint (PROTOCOL.md 12.8). apps-wan Traefik terminates TLS for connect.hsulab.net and sends
// /v1/browser to this plain-HTTP listener. One WebSocket carries one SSH stream, with no yamux: the relay
// sends BrowserChallenge, reads BrowserHello signed by a terminal key from the feed, sets the requester from
// that key and splices the rest (requester proof, Noise, SSH) to the target like a client request. The relay
// never sees plaintext. Every refusal closes the WebSocket with close code 4403 and the code as its reason.
const (
	browserPath = "/v1/browser"
	// browserHelloTimeout bounds the wait for BrowserHello after the challenge. The page signs the hello with a key it
	// already holds (no prompt), so a short wait suffices, and an unauthenticated connection holds its pending slot
	// for at most this long (audit F8; was 10 s).
	browserHelloTimeout = 4 * time.Second
	// maxBrowserStreamsPerUser is the number of open browser streams one user may hold.
	maxBrowserStreamsPerUser = 8
	// browserRefusalStatus is the WebSocket close code of every refusal.
	browserRefusalStatus websocket.StatusCode = 4403
	// browserTransport labels browser streams in audit events.
	browserTransport = "browser"
	// browserHeadLimit bounds the upgrade request head.
	browserHeadLimit = 16 << 10
	// browserHelloReadLimit bounds one WebSocket message before the hello: a length-prefixed hello frame.
	browserHelloReadLimit = clientstream.MaxBrowserFrame + 4
	// browserStreamReadLimit bounds one WebSocket message of the spliced stream. The largest one is a length-prefixed
	// requester proof, which holds the member's whole chain.
	browserStreamReadLimit = clientstream.MaxProof + 4
)

// Refusal codes of the browser endpoint, before the splice. After it, the stream refusal codes apply.
const (
	refuseBrowserOrigin          = "browser_origin"
	refuseBrowserHelloInvalid    = "browser_hello_invalid"
	refuseBrowserKeyExpired      = "browser_key_expired"
	refuseBrowserKeyClosed       = "browser_key_closed"
	refuseBrowserMachineMismatch = "browser_machine_mismatch"
	refuseBrowserUserDisabled    = "browser_user_disabled"
	refuseBrowserLimit           = "browser_limit"
)

// unknownBrowserKey is the stand-in for a key the relay does not hold: a fixed public key, so verifying against it
// costs what a real verification costs and never succeeds for a key nobody holds.
var unknownBrowserKey = ed25519.NewKeyFromSeed(seedOf("hsulab-connect relay: unknown browser terminal key")).Public().(ed25519.PublicKey)

// browserStream is the requester endpoint of a browser pipe: the WebSocket as a byte stream of binary
// messages. It has no half-close, so the end of either direction closes it. Deadlines are ignored: on a
// WebSocket they tear the connection down before its close frame is sent, and closing unblocks reads and
// writes anyway.
type browserStream struct {
	net.Conn
	ws   *websocket.Conn
	once sync.Once
	// source is the admitted client address, for audit.
	source string
}

func newBrowserStream(ws *websocket.Conn) *browserStream {
	return &browserStream{
		Conn: websocket.NetConn(context.Background(), ws, websocket.MessageBinary),
		ws:   ws,
	}
}

// closeWithReason closes the WebSocket once: 1000 for a normal end, otherwise 4403 with reason (a refusal
// code or the reason a pipe was cut). The close handshake runs in the background, so a peer that does not
// answer cannot hold up a cut; the library bounds it.
func (b *browserStream) closeWithReason(reason string) {
	b.once.Do(func() {
		code, text := websocket.StatusNormalClosure, ""
		switch reason {
		case "", cutDone, cutTargetClosed, cutRequesterReset:
		default:
			code, text = browserRefusalStatus, reason
		}
		go func() { _ = b.ws.Close(code, text) }()
	})
}

// Close ends the stream normally.
func (b *browserStream) Close() error {
	b.closeWithReason(cutDone)
	return nil
}

// CloseWrite ends the stream: a WebSocket has no half-close.
func (b *browserStream) CloseWrite() error { return b.Close() }

// SetDeadline is a no-op; see browserStream.
func (b *browserStream) SetDeadline(time.Time) error { return nil }

// browserSlots counts the open browser streams of each user.
type browserSlots struct {
	mu   sync.Mutex
	open map[string]int
}

// acquire takes a slot for userID. It reports false when the user already holds the maximum. release
// must be called once for every acquired slot.
func (s *browserSlots) acquire(userID string) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = make(map[string]int)
	}
	if s.open[userID] >= maxBrowserStreamsPerUser {
		return nil, false
	}
	s.open[userID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.open[userID]--
			if s.open[userID] <= 0 {
				delete(s.open, userID)
			}
		})
	}, true
}

// browserHandler serves the browser endpoint.
func (r *Relay) browserHandler() http.Handler {
	return r.browserEndpoint(r.spliceBrowser)
}

// browserOpen is called only with a verified terminal key and signed hello.
type browserOpen func(context.Context, *browserStream, terminalKeyRec, *controlv1.StreamHeader)

func (r *Relay) browserEndpoint(open browserOpen) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+browserPath, func(w http.ResponseWriter, req *http.Request) {
		r.serveBrowser(w, req, open)
	})
	return mux
}

// serveBrowser admits the client address, upgrades and runs one browser stream. The Origin is checked
// after the upgrade so that the browser can read the refusal code (a failed upgrade shows only 1006).
func (r *Relay) serveBrowser(w http.ResponseWriter, req *http.Request, open browserOpen) {
	ip := browserClientIP(req, r.cfg.ProxyTrusted)
	if err := r.adm.Admit(ip); err != nil {
		r.metrics.handshakeFail.Inc("browser_admission")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	// A connection that has not completed its hello holds a pending slot, bounded in total and per source, so that
	// unauthenticated connections cannot fill the endpoint (PROTOCOL.md 12.8). The slot is released once the hello
	// has been read or refused.
	release, ok := r.browserPending.acquire(ip)
	if !ok {
		r.metrics.handshakeFail.Inc("browser_pending")
		r.metrics.limitDrops.Inc(limitBrowserPending)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	// The Origin check is done here, exactly against the configured list, instead of the library's
	// same-host rule: the page is on the Portal origin, not on connect.hsulab.net.
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		release()
		return
	}
	// Before the hello, one message may be no larger than a hello frame.
	ws.SetReadLimit(browserHelloReadLimit)
	bs := newBrowserStream(ws)
	bs.source = ip.String()
	if !r.browserOriginAllowed(req.Header.Values("Origin")) {
		release()
		r.refuseBrowser(bs, refuseBrowserOrigin)
		return
	}
	r.runBrowserStream(req.Context(), bs, release, open)
}

// browserPending counts the browser connections that have not completed their hello, in total and per source.
// A source is an IPv4 address or the /64 of an IPv6 address, so one host cannot spread its attempts over a block.
type browserPending struct {
	mu         sync.Mutex
	total      int
	perSource  map[netip.Addr]int
	perBlock   map[netip.Addr]int
	limitTotal int
	limitSrc   int
	limitBlock int
}

// Defaults of the pending bounds, used when the configuration leaves them zero (DefaultConfig sets the same).
const (
	defaultBrowserPending          = 256
	defaultBrowserPendingPerSource = 8
)

func newBrowserPending(total, perSource int) *browserPending {
	if total <= 0 {
		total = defaultBrowserPending
	}
	if perSource <= 0 {
		perSource = defaultBrowserPendingPerSource
	}
	return &browserPending{
		perSource: make(map[netip.Addr]int), perBlock: make(map[netip.Addr]int),
		limitTotal: total, limitSrc: perSource, limitBlock: browserBlockFactor * perSource,
	}
}

// browserBlockFactor sets the bound of one IPv6 /48 (an IPv4 /24) to this many sources' worth of pending
// connections, so one allocation cannot fill the endpoint with many /64s (audit F8).
const browserBlockFactor = 4

// pendingBlock is the wider block an address counts against: its IPv6 /48 or IPv4 /24.
func pendingBlock(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 48).Masked().Addr()
	}
	return netip.PrefixFrom(ip, 24).Masked().Addr()
}

// pendingSource is the bucket an address counts against.
func pendingSource(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

// acquire takes a pending slot for ip. It reports false when the total or the source bound is reached. The returned
// release is idempotent.
func (p *browserPending) acquire(ip netip.Addr) (release func(), ok bool) {
	if !ip.IsValid() {
		return nil, false
	}
	src, block := pendingSource(ip), pendingBlock(ip)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total >= p.limitTotal || p.perSource[src] >= p.limitSrc || p.perBlock[block] >= p.limitBlock {
		return nil, false
	}
	p.total++
	p.perSource[src]++
	p.perBlock[block]++
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.total--
			p.perSource[src]--
			if p.perSource[src] <= 0 {
				delete(p.perSource, src)
			}
			p.perBlock[block]--
			if p.perBlock[block] <= 0 {
				delete(p.perBlock, block)
			}
		})
	}, true
}

// browserOriginAllowed reports whether the request carries exactly one Origin from the configured list.
func (r *Relay) browserOriginAllowed(origins []string) bool {
	return len(origins) == 1 && containsString(r.cfg.BrowserOrigins, origins[0])
}

// refuseBrowser counts a refusal of the browser endpoint and closes the WebSocket with its code.
func (r *Relay) refuseBrowser(bs *browserStream, code string) {
	r.refuseBrowserFor(bs, code, browserWho{})
}

// refuseBrowserFor is refuseBrowser for a connection whose key or user the relay knows: the refusal is audited with them.
func (r *Relay) refuseBrowserFor(bs *browserStream, code string, who browserWho) {
	r.metrics.browserStreams.Inc(code)
	r.refuse(code)
	r.auditBrowserRefusal(bs, code, who)
	bs.closeWithReason(code)
}

// runBrowserStream runs the challenge and hello, applies the checks of 12.8 and splices the stream. release frees the
// connection's pending slot once the hello is verified or refused.
func (r *Relay) runBrowserStream(ctx context.Context, bs *browserStream, release func(), open browserOpen) {
	hello, nonce, ok := r.readBrowserHello(bs)
	if !ok {
		release()
		return
	}
	bs.ws.SetReadLimit(browserStreamReadLimit)
	h := hello.GetHeader()
	if h.GetKind() != controlv1.StreamHeader_KIND_SSH || h.GetTargetMachineId() == "" {
		release()
		r.refuseBrowser(bs, refuseBrowserHelloInvalid)
		return
	}
	key, verified := r.dir.verifyBrowserArrival(ctx, hello, nonce)
	release()
	if !verified {
		r.refuseBrowser(bs, refuseBrowserHelloInvalid)
		return
	}
	now := time.Now()
	who := browserWho{userID: key.userID, keyID: key.keyID, machineID: h.GetTargetMachineId()}
	if code := browserKeyRefusal(key, h, now); code != "" {
		r.refuseBrowserFor(bs, code, who)
		return
	}
	if r.dir.userDisabled(key.userID) {
		r.refuseBrowserFor(bs, refuseBrowserUserDisabled, who)
		return
	}
	slot, ok := r.browserSlots.acquire(key.userID)
	if !ok {
		r.refuseBrowserFor(bs, refuseBrowserLimit, who)
		return
	}
	defer slot()
	open(ctx, bs, key, h)
}

// readBrowserHello sends the challenge and reads the hello within browserHelloTimeout. On failure the
// stream is already refused.
func (r *Relay) readBrowserHello(bs *browserStream) (*controlv1.BrowserHello, []byte, bool) {
	nonce := make([]byte, clientstream.BrowserNonceSize)
	_, _ = rand.Read(nonce) // crypto/rand.Read never fails
	timeout := time.AfterFunc(browserHelloTimeout, func() { r.refuseBrowser(bs, refuseBrowserHelloInvalid) })
	challenge := &controlv1.BrowserChallenge{Nonce: nonce, ServerTimeUnixMs: time.Now().UnixMilli()}
	if err := clientstream.WriteBrowserChallenge(bs, challenge); err != nil {
		if timeout.Stop() {
			_ = bs.Close()
		}
		return nil, nil, false
	}
	hello, err := clientstream.ReadBrowserHello(bs)
	if !timeout.Stop() {
		return nil, nil, false // the timeout already refused the stream
	}
	if err != nil {
		r.refuseBrowser(bs, refuseBrowserHelloInvalid)
		return nil, nil, false
	}
	return hello, nonce, true
}

// browserKeyRefusal checks a verified hello against the state of its terminal key: expiry, the open
// window for new streams, and the machine the key is for.
func browserKeyRefusal(key terminalKeyRec, h *controlv1.StreamHeader, now time.Time) string {
	switch {
	case !now.Before(key.expiresAt):
		return refuseBrowserKeyExpired
	case !now.Before(key.openUntil):
		return refuseBrowserKeyClosed
	case key.machineID != h.GetTargetMachineId():
		return refuseBrowserMachineMismatch
	}
	return ""
}

// spliceBrowser sets the requester from the terminal key and splices the stream exactly like a client
// request. The pipe is cut when the key expires; a revocation of the key or user cuts it through the feed.
func (r *Relay) spliceBrowser(_ context.Context, bs *browserStream, key terminalKeyRec, h *controlv1.StreamHeader) {
	kind := h.GetKind()
	machineID := h.GetTargetMachineId()
	if reason := r.checkRequest(key.keyID, key.userID, machineID, h.GetService(), h.GetGrantId(), kind); reason != "" {
		r.metrics.browserStreams.Inc(reason)
		r.refuseClose(bs, reason)
		r.auditBrowserRefusal(bs, reason, browserWho{userID: key.userID, keyID: key.keyID, machineID: machineID})
		return
	}
	p := browserPipe(bs, key, h)
	expiry := time.AfterFunc(time.Until(key.expiresAt), func() { p.cut(refuseBrowserKeyExpired) })
	defer expiry.Stop()
	r.startPipe(context.Background(), p, targetHeader(h, key.userID, key.keyID), refuseTargetOpen)
}

func browserPipe(bs *browserStream, key terminalKeyRec, h *controlv1.StreamHeader) *pipe {
	return &pipe{
		machineID: key.machineID,
		userID:    key.userID,
		keyID:     key.keyID,
		grantID:   h.GetGrantId(),
		account:   h.GetSshAccount(),
		service:   h.GetService(),
		kind:      h.GetKind(),
		client:    bs,
		browser:   true,
		sourceIP:  bs.source,
		sessionID: uuid.NewString(),
	}
}

// browserOpened counts and audits a browser stream whose splice starts. The event names the terminal key, the session
// and the source address. The SSH login account is the one the header binds (StreamHeader.ssh_account, PROTOCOL.md
// 12.28): the session report carries it, and hsulabd refuses any other login name on that tunnel.
func (r *Relay) browserOpened(p *pipe) {
	r.metrics.browserStreams.Inc("opened")
	r.log.Debug("audit", "action", "session.open", "machine", p.machineID, "transport", browserTransport,
		"keyId", p.keyID, "session", p.sessionID, "sourceIp", p.sourceIP)
	r.uplink.auditEvent(auditItem{
		At: nowString(), MachineID: p.machineID, Action: "session.open", Transport: browserTransport,
		UserID: p.userID, GrantID: p.grantID, KeyID: p.keyID, SessionID: p.sessionID, SourceIP: p.sourceIP,
	})
}

// browserClientIP is the client address of a browser request: the peer, or, when the peer is a trusted
// proxy, the right-most X-Forwarded-For entry that is not itself a trusted proxy. An entry that does not
// parse yields the invalid address, which admission refuses.
func browserClientIP(req *http.Request, trusted []netip.Prefix) netip.Addr {
	ap, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer := ap.Addr().Unmap()
	if !trustedBy(trusted, peer) {
		return peer
	}
	var hops []string
	for _, v := range req.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return netip.Addr{}
		}
		ip = ip.Unmap()
		if !trustedBy(trusted, ip) {
			return ip
		}
	}
	return peer
}

// seedOf derives a 32-byte key seed from a label.
func seedOf(label string) []byte {
	sum := sha256.Sum256([]byte(label))
	return sum[:]
}

// verifyBrowserArrival handles a hello arriving before its just-created key
// reaches the edge. All waiters share the ordinary snapshot stream. No hello
// can generate an API request. The pending admission slot stays held, and
// unknown keys and invalid signatures take the same path (PROTOCOL 12.8).
func (d *directory) verifyBrowserArrival(ctx context.Context, hello *controlv1.BrowserHello, nonce []byte) (terminalKeyRec, bool) {
	ctx, cancel := context.WithTimeout(ctx, browserHelloTimeout)
	defer cancel()
	for {
		d.mu.RLock()
		changed := d.terminalUpdated
		d.mu.RUnlock()
		key, known := d.terminalKey(hello.GetTerminalKeyId(), time.Now())
		pub := unknownBrowserKey
		if known {
			pub = key.pub
		}
		if err := clientstream.VerifyBrowserHello(hello, nonce, pub); err == nil && known && ctx.Err() == nil {
			return key, true
		}
		if changed == nil {
			return terminalKeyRec{}, false
		}
		select {
		case <-ctx.Done():
			return terminalKeyRec{}, false
		case <-changed:
		}
	}
}
