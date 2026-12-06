package relay

import (
	"errors"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// errNoMachineKey is returned when a document arrives from a machine whose key is not in the feed.
var errNoMachineKey = errors.New("relay: machine key is not known")

// pinnedMachineKey returns the machine key as a pinned Ed25519 key for document checks.
func (r *Relay) pinnedMachineKey(machineID string) (policy.PinnedKey, string, error) {
	pub, owner, ok := r.dir.machineKey(machineID)
	if !ok {
		return policy.PinnedKey{}, "", errNoMachineKey
	}
	return policy.PinnedKey{ID: transport.KeyID(pub), Type: policy.KeyTypeEd25519, Public: pub}, owner, nil
}

// handleInventory forwards inventory when its hash changed. connect-api writes only changes.
func (r *Relay) handleInventory(c *carrier, inv *controlv1.Inventory) {
	if !r.hub.setInventoryHash(c.machineID, inv.GetHash()) {
		return
	}
	gpus := make([]map[string]any, 0, len(inv.GetGpus()))
	for _, g := range inv.GetGpus() {
		gpus = append(gpus, map[string]any{"name": g.GetName(), "memoryTotalBytes": g.GetMemoryTotalBytes()})
	}
	disks := make([]map[string]any, 0, len(inv.GetDisks()))
	for _, d := range inv.GetDisks() {
		disks = append(disks, map[string]any{"mount": d.GetMount(), "totalBytes": d.GetTotalBytes()})
	}
	r.uplink.report(map[string]any{
		"type": "inventory", "machineId": c.machineID, "at": nowString(), "hash": inv.GetHash(),
		"cpuModel": inv.GetCpuModel(), "cpuCores": inv.GetCpuCores(), "memoryTotalBytes": inv.GetMemoryTotalBytes(),
		"gpus": gpus, "disks": disks,
	})
}

// handleHostKeys verifies the signed host keys against the machine key and forwards them. A
// document that does not verify is dropped and counted.
func (r *Relay) handleHostKeys(c *carrier, hk *controlv1.HostKeys) {
	pinned, _, err := r.pinnedMachineKey(c.machineID)
	if err != nil {
		r.metrics.refused.Inc("host_keys_unknown_machine")
		return
	}
	env, err := policy.DecodeEnvelope(hk.GetSignedDocument())
	if err != nil {
		r.metrics.refused.Inc("host_keys_invalid")
		return
	}
	doc, err := policy.AcceptHostKeys(env, pinned, policy.Verifier{})
	if err != nil || doc.MachineID != c.machineID {
		r.metrics.refused.Inc("host_keys_invalid")
		return
	}
	r.uplink.report(map[string]any{
		"type": "host_keys", "machineId": c.machineID, "at": nowString(),
		"signedDocument": policy.EncodeBase64URL(hk.GetSignedDocument()),
	})
}

// handleGrantNotice verifies a grant notice signed by the origin machine, forwards it to connect-api
// (which queues push and email), and relays it to the owner's other online machines.
func (r *Relay) handleGrantNotice(c *carrier, out *controlv1.GrantNoticeOut) {
	pinned, owner, err := r.pinnedMachineKey(c.machineID)
	if err != nil {
		r.metrics.refused.Inc("grant_notice_unknown_machine")
		return
	}
	env, err := policy.DecodeEnvelope(out.GetNotice())
	if err != nil {
		r.metrics.refused.Inc("grant_notice_invalid")
		return
	}
	notice, err := policy.AcceptGrantNotice(env, pinned, policy.Verifier{})
	if err != nil || notice.MachineID != c.machineID {
		r.metrics.refused.Inc("grant_notice_invalid")
		return
	}
	r.uplink.report(map[string]any{
		"type": "grant_notice", "machineId": c.machineID, "at": nowString(),
		"notice": policy.EncodeBase64URL(out.GetNotice()),
	})
	if owner == "" {
		return
	}
	forward := &controlv1.Envelope{Body: &controlv1.Envelope_GrantNotice{GrantNotice: &controlv1.GrantNotice{
		Notice: out.GetNotice(), OriginMachineId: c.machineID,
	}}}
	for _, id := range r.dir.ownedMachines(owner, c.machineID) {
		_ = r.hub.sendToMachine(id, forward)
	}
}

// reportDirectoryStatus forwards whether the Portal key set trusts the directory signing kid. An untrusted kid
// reaches connect-api as a directory_status report, which marks the machine as needing a Portal key re-pin.
func (r *Relay) reportDirectoryStatus(machineID string, ds *controlv1.DirectoryStatus) {
	r.uplink.report(map[string]any{
		"type": "directory_status", "machineId": machineID, "at": nowString(),
		"trusted": ds.GetTrusted(), "kid": ds.GetKid(),
	})
}

// reportRouteState forwards route health reported by a daemon.
func (r *Relay) reportRouteState(machineID string, rs *controlv1.RouteState) {
	entries := make([]map[string]any, 0, len(rs.GetRoutes()))
	for _, e := range rs.GetRoutes() {
		entries = append(entries, map[string]any{"routeId": e.GetRouteId(), "health": e.GetHealth().String()})
	}
	r.uplink.report(map[string]any{"type": "route_state", "machineId": machineID, "at": nowString(), "routes": entries})
}

// reportLocalAccounts forwards the account ledger of a daemon. Each report is the complete list, so
// an empty list is sent too: it retires every account the server still holds for the machine.
func (r *Relay) reportLocalAccounts(machineID string, la *controlv1.LocalAccounts) {
	accounts := make([]map[string]any, 0, len(la.GetAccounts()))
	for _, a := range la.GetAccounts() {
		if a == nil {
			continue
		}
		item := map[string]any{
			"username":  a.GetUsername(),
			"forUserId": a.GetForUserId(),
			"createdAt": a.GetCreatedAt().AsTime().UTC().Format(time.RFC3339),
			"groups":    append([]string{}, a.GetGroups()...),
		}
		if a.HomeBytes != nil {
			item["homeBytes"] = a.GetHomeBytes()
		}
		accounts = append(accounts, item)
	}
	r.uplink.report(map[string]any{"type": "local_accounts", "machineId": machineID, "accounts": accounts})
}

// maxSshdAccounts bounds one sshd_status report. The daemon lists only would-be-mapped names, a few per
// member; a longer list is cut rather than refused so the listening and host-key flags still arrive.
const maxSshdAccounts = 256

// reportSshdStatus forwards the daemon's sshd status (PROTOCOL.md 12.5). The daemon sends it only when it
// changes, so every report is forwarded.
func (r *Relay) reportSshdStatus(machineID string, st *controlv1.SshdStatus) {
	accounts := make([]map[string]any, 0, len(st.GetAccounts()))
	for _, a := range st.GetAccounts() {
		if a == nil || a.GetUsername() == "" {
			continue
		}
		if len(accounts) == maxSshdAccounts {
			break
		}
		accounts = append(accounts, map[string]any{"username": a.GetUsername(), "exists": a.GetExists(), "system": a.GetSystem()})
	}
	r.uplink.report(map[string]any{
		"type": "sshd_status", "machineId": machineID, "at": nowString(),
		"listening": st.GetListening(), "hostKeys": st.GetHostKeys(), "accounts": accounts,
	})
}

// sessionKind maps a data stream kind to the kind of its session report. UDP streams are not reported.
func sessionKind(k controlv1.StreamHeader_Kind) (string, bool) {
	switch k {
	case controlv1.StreamHeader_KIND_FORWARD:
		return "FORWARD", true
	case controlv1.StreamHeader_KIND_SSH:
		return "SSH", true
	case controlv1.StreamHeader_KIND_HTTP_ROUTE:
		return "ROUTE", true
	}
	return "", false
}

// reportSession queues the session report of a pipe that was spliced. in counts the bytes from the
// requester to the machine, out the bytes from the machine to the requester.
func (r *Relay) reportSession(p *pipe, in, out uint64, ended time.Time) {
	kind, ok := sessionKind(p.kind)
	if !ok {
		return
	}
	r.uplink.report(map[string]any{
		"type": "session", "machineId": p.machineID, "sessionId": p.sessionID, "kind": kind, "service": p.service,
		"userId": p.userID, "deviceKeyId": p.keyID, "grantId": p.grantID,
		"startedAt": p.startedAt.UTC().Format(time.RFC3339), "endedAt": ended.UTC().Format(time.RFC3339),
		"bytesIn": in, "bytesOut": out,
	})
}
