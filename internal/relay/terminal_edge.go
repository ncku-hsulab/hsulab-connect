package relay

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
)

// TerminalEdgeRequest binds a verified browser session to one enrolled
// machine and the grant and account signed in BrowserHello. It deliberately
// carries no browser-selected network address, service or port.
type TerminalEdgeRequest struct {
	MachineID, MachineKeyID string
	UserID, KeyID           string
	GrantID, Account        string
}

// TerminalEdgeDialer must authorize the complete request, resolve the machine
// key against a trusted mesh lease, and dial only its private terminal TCP 22.
// The target consumes the Connect header, requester proof and Noise IK before
// SSH. A raw host sshd, arbitrary TCP proxy or relay fallback is not compatible.
type TerminalEdgeDialer func(context.Context, TerminalEdgeRequest) (net.Conn, error)

// TerminalEdgeHandler exposes /v1/browser on a separate listener. The default
// relay listener retains its original carrier path. Both share the admission
// limits, authenticated hello, expiry, live revocation feed and session audit.
func (r *Relay) TerminalEdgeHandler(dial TerminalEdgeDialer) http.Handler {
	return r.browserEndpoint(func(ctx context.Context, bs *browserStream, key terminalKeyRec, h *controlv1.StreamHeader) {
		who := browserWho{userID: key.userID, keyID: key.keyID, machineID: key.machineID}
		if h.GetPort() != clientstream.SSHPort || h.GetRouteId() != "" || h.GetService() != "" ||
			h.GetGrantId() == "" || !policy.ValidAccount(h.GetSshAccount()) || len(h.ProtoReflect().GetUnknown()) != 0 {
			r.refuseBrowserFor(bs, refuseBrowserHelloInvalid, who)
			return
		}
		if dial == nil || r.shuttingDown() {
			r.refuseBrowserFor(bs, refuseTargetOffline, who)
			return
		}
		p := browserPipe(bs, key, h)
		open, cancel := context.WithTimeout(ctx, helloTimeout)
		defer cancel()
		p.client = terminalClient{bs, cancel}
		if err := r.hub.reservePipe(p); err != nil {
			r.refuseBrowserFor(bs, refusalOfBudget(err), who)
			return
		}
		// Register before rechecking the feed. A concurrent reduction must
		// either be visible below or cut this very pipe, including a pending dial.
		expiry := time.AfterFunc(time.Until(key.expiresAt), func() { p.cut(refuseBrowserKeyExpired) })
		defer expiry.Stop()
		fail := func(reason string) {
			r.hub.releasePipe(p)
			r.refusePipe(p, reason)
			r.auditBrowserRefusal(bs, reason, who)
			p.cut(reason)
		}
		req, reason := r.terminalRequest(key, h)
		if reason != "" {
			fail(reason)
			return
		}
		conn, err := dial(open, req)
		if err != nil || !terminalDestination(conn) {
			if conn != nil {
				_ = conn.Close()
			}
			fail(refuseTargetOpen)
			return
		}
		if !p.setTarget(terminalTarget{conn}) {
			_ = conn.Close()
			r.hub.releasePipe(p)
			return
		}
		current, reason := r.terminalRequest(key, h)
		if reason != "" {
			fail(reason)
			return
		}
		deadline, _ := open.Deadline()
		if current != req || open.Err() != nil || conn.SetDeadline(deadline) != nil ||
			clientstream.WriteHeader(conn, targetHeader(h, key.userID, key.keyID)) != nil ||
			conn.SetDeadline(time.Time{}) != nil {
			fail(refuseTargetOpen)
			return
		}
		cancel()
		r.countPipeOpened(p)
		r.browserOpened(p)
		r.runPipe(p)
	})
}

// terminalRequest checks the current feed without requiring an online legacy
// carrier. Account authorization still belongs to the mesh dialer and daemon.
func (r *Relay) terminalRequest(key terminalKeyRec, h *controlv1.StreamHeader) (TerminalEdgeRequest, string) {
	var none TerminalEdgeRequest
	if r.shuttingDown() {
		return none, refuseTargetOffline
	}
	now := time.Now()
	live, ok := r.dir.terminalKey(key.keyID, now)
	if !ok || live.userID != key.userID || live.machineID != key.machineID || !live.expiresAt.Equal(key.expiresAt) {
		return none, refuseRevokedKey
	}
	if reason := browserKeyRefusal(live, h, now); reason != "" {
		return none, reason
	}
	if r.dir.userDisabled(key.userID) {
		return none, refuseBrowserUserDisabled
	}
	grant := h.GetGrantId()
	if r.dir.grantRevoked(grant) || (grant == adminGrant && r.dir.adminRemoved(key.userID)) {
		return none, refuseGrantRevoked
	}
	pub, owner, ok := r.dir.machineKey(key.machineID)
	if !ok {
		return none, refuseTargetUnknown
	}
	machineKey := policy.KeyIDFor(pub)
	machine, ok := r.dir.identifyMachine(machineKey)
	if !ok || machine.id != key.machineID || machine.removed || machine.revoked {
		return none, refuseTargetUnknown
	}
	if grant == "owner" && owner != key.userID {
		return none, refuseGrantRevoked
	}
	for _, change := range r.dir.reductionsFor(key.machineID) {
		switch change.kind {
		case accesschange.KindDisableSSH, accesschange.KindDisablePortalCert:
			return none, goodbyeReduced
		case accesschange.KindDisableAdmins:
			if grant == adminGrant {
				return none, goodbyeReduced
			}
		case accesschange.KindRemoveGranteeAccount:
			if user, account, ok := accesschange.GranteeOf(change.target); ok && user == key.userID && account == h.GetSshAccount() {
				return none, goodbyeReduced
			}
		}
	}
	return TerminalEdgeRequest{
		MachineID: key.machineID, MachineKeyID: machineKey, UserID: key.userID,
		KeyID: key.keyID, GrantID: grant, Account: h.GetSshAccount(),
	}, ""
}

func terminalDestination(c net.Conn) bool {
	if c == nil || c.RemoteAddr() == nil || c.RemoteAddr().Network() != "tcp" {
		return false
	}
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	return err == nil && ap.Port() == clientstream.SSHPort && mesh.NodeIP(ap.Addr())
}

type terminalClient struct {
	*browserStream
	cancel context.CancelFunc
}

func (c terminalClient) Close() error {
	c.cancel()
	return c.browserStream.Close()
}

type terminalTarget struct{ net.Conn }

func (c terminalTarget) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
