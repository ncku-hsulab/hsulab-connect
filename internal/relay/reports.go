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
	if !r.notices.allow(c.machineID, owner, out.GetNotice(), time.Now()) {
		r.metrics.refused.Inc("grant_notice_limited")
		r.metrics.limitDrops.Inc(limitGrantNotice)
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

// member; a longer list is cut rather than refused so the listening and host-key flags still arrive.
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
		"userId": p.userID, "deviceKeyId": p.keyID, "grantId": p.grantID, "account": p.account,
		"startedAt": p.startedAt.UTC().Format(time.RFC3339), "endedAt": ended.UTC().Format(time.RFC3339),
		"bytesIn": in, "bytesOut": out,
	})
}
