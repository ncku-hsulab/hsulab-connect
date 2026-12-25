package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
)

// Feed item kinds (PROTOCOL.md section 7). Unknown kinds are skipped; their sequence number is
// still consumed so that the relay never asks for them again.
const (
	kindMachineKey  = "machine_key"
	kindUserChain   = "user_chain"
	kindPolicy      = "policy"
	kindCommand     = "command"
	kindRouteAttach = "route_attach"
	kindRouteDetach = "route_detach"
	kindAccessView  = "access_view"
	// kindAccessChange carries every access change (PROTOCOL.md 12.15): revocations, grant ends, disabled users, removed
	// machines and the owner's policy reductions. It is one feed kind, and applyAccessChange is its only applier.
	kindAccessChange = accesschange.FeedKind
	// kindMachineSettings carries the machine's settings (autoUpdate). kindAccountRemoval carries a
	// signed account-removal envelope for the machine.
	kindMachineSettings = "machine_settings"
	kindAccountRemoval  = "account_removal"
	// kindAccountConfirm carries a shared-server account confirmation.
	kindAccountConfirm = "account_confirm"
)

// feedHead is the part of every feed item the dispatcher reads before decoding the kind.
type feedHead struct {
	Seq       uint64 `json:"seq"`
	Kind      string `json:"kind"`
	MachineID string `json:"machineId"`
}

// runFeed keeps the feed connected, resuming from the last applied sequence number with backoff.
func (r *Relay) runFeed(ctx context.Context) {
	delay := time.Second
	for {
		progressed, err := r.feedOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if progressed {
			delay = time.Second
		}
		r.metrics.feedDisconnects.Inc(feedEndReason(err))
		// The feed is rotated on purpose every feedMaxAge: a clean end is debug. A failure starts one warn line and its
		// repeats are debug, so an unreachable connect-api does not fill the logs.
		switch {
		case errors.Is(err, io.EOF):
			r.log.Debug("feed rotated", "after_seq", r.dir.lastFeedSeq())
		case r.feedFailures.Fail("feed", err.Error()):
			r.log.Warn("feed disconnected", "error", err.Error(), "after_seq", r.dir.lastFeedSeq(), "retry_in", delay.String())
		default:
			r.log.Debug("feed still disconnected", "error", err.Error(), "retry_in", delay.String())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
}

// feedOnce runs one connection to connect-api's feed. It reports whether any item was applied.
func (r *Relay) feedOnce(ctx context.Context) (bool, error) {
	after := r.dir.lastFeedSeq()
	url := r.cfg.FeedURL + "/internal/feed?after=" + strconv.FormatUint(after, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, &feedStatusError{status: resp.StatusCode}
	}
	if r.feedFailures.Recover("feed") {
		r.log.Info("feed connected again")
	}
	r.feedConnected.Store(true)
	defer r.feedConnected.Store(false)
	dec := json.NewDecoder(resp.Body)
	progressed := false
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return progressed, err
		}
		if r.applyFeedItem(raw) {
			progressed = true
		}
	}
}

// applyFeedItem applies one item in order. Side effects run after the directory lock is released.
func (r *Relay) applyFeedItem(raw []byte) bool {
	var head feedHead
	if err := json.Unmarshal(raw, &head); err != nil || head.Seq == 0 {
		r.itemError("unknown", "item_invalid")
		return false
	}
	if head.Seq <= r.dir.lastFeedSeq() {
		return false
	}
	r.metrics.feedItems.Inc(metricLabel(head.Kind))
	r.feedLastItem.Store(time.Now().Unix())
	effects := r.dispatchFeed(head, raw)
	r.dir.setSeq(head.Seq)
	for _, fn := range effects {
		fn()
	}
	return true
}

// feedStatusError is a feed answer other than 200.
type feedStatusError struct{ status int }

func (e *feedStatusError) Error() string { return fmt.Sprintf("feed status %d", e.status) }

// feedEndReason names why one feed connection ended, for relay_feed_disconnects_total. connect-api ends every feed stream
// after feedMaxAge on purpose: that clean end is "rotated".
func feedEndReason(err error) string {
	var status *feedStatusError
	var syntax *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.EOF):
		return "rotated"
	case errors.As(err, &status):
		return "status"
	case errors.As(err, &syntax), errors.As(err, &typeErr):
		return "decode"
	}
	return "transport"
}

// itemError counts a feed or snapshot item the relay could not apply.
func (r *Relay) itemError(kind, code string) {
	r.metrics.feedItemErrors.Inc(metricLabel(kind), code)
}

// dispatchFeed decodes one item and updates the directory. It returns the side effects.
func (r *Relay) dispatchFeed(head feedHead, raw []byte) []func() {
	switch head.Kind {
	case kindMachineKey:
		return r.applyMachineKey(head, raw)
	case kindUserChain:
		return r.applyUserChain(raw)
	case kindPolicy:
		return r.applyPolicy(head, raw)
	case kindCommand:
		return r.applyCommand(head, raw)
	case kindRouteAttach:
		return r.applyRouteAttach(head, raw)
	case kindRouteDetach:
		return r.applyRouteDetach(head, raw)
	case kindAccessView:
		return r.accessViewsChanged()
	case kindAccessChange:
		return r.applyAccessChange(head, raw)
	case kindMachineSettings:
		return r.applyMachineSettings(head, raw)
	case kindAccountRemoval:
		return r.applyAccountRemoval(head, raw)
	case kindAccountConfirm:
		return r.applyAccountConfirm(head, raw)
	case kindTerminalKey:
		return r.applyTerminalKey(head, raw)
	default:
		return nil
	}
}

func (r *Relay) applyMachineKey(head feedHead, raw []byte) []func() {
	var p struct {
		KeyID       string `json:"keyId"`
		PublicKey   string `json:"publicKey"`
		OwnerUserID string `json:"ownerUserId"`
		AutoUpdate  *bool  `json:"autoUpdate"`
	}
	if json.Unmarshal(raw, &p) != nil || head.MachineID == "" {
		return nil
	}
	pub, err := policy.DecodeBase64URL(p.PublicKey)
	if err != nil || len(pub) != 32 || transport.KeyID(pub) != p.KeyID {
		r.log.Warn("machine key item rejected", "seq", head.Seq)
		return nil
	}
	r.dir.setMachineKey(head.MachineID, p.KeyID, pub, p.OwnerUserID)
	// An item without autoUpdate means the default, which keeps automatic updates on.
	autoUpdate := true
	if p.AutoUpdate != nil {
		autoUpdate = *p.AutoUpdate
	}
	r.dir.setAutoUpdate(head.MachineID, autoUpdate)
	return nil
}

func (r *Relay) applyUserChain(raw []byte) []func() {
	var p struct {
		UserID    string `json:"userId"`
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.KeyID == "" {
		r.log.Debug("user chain item rejected", "keyId", p.KeyID, "decode_error", err != nil)
		return nil
	}
	// A revoked key is not announced here: its access change ends it (PROTOCOL.md 12.15).
	// Only Ed25519 device keys can authenticate a relay session. Passkeys are never relay keys.
	pub, err := policy.DecodeBase64URL(p.PublicKey)
	if err != nil || len(pub) != 32 || transport.KeyID(pub) != p.KeyID {
		r.log.Debug("user chain item is not an Ed25519 device key", "keyId", p.KeyID)
		return nil
	}
	r.dir.addDevice(p.KeyID, p.UserID)
	return nil
}

func (r *Relay) applyPolicy(head feedHead, raw []byte) []func() {
	var p struct {
		Version  uint64 `json:"version"`
		HeadHash string `json:"headHash"`
		Envelope string `json:"envelope"`
	}
	if json.Unmarshal(raw, &p) != nil || head.MachineID == "" {
		return nil
	}
	rec, err := parsePolicy(head.MachineID, []byte(p.Envelope))
	if err != nil || rec.version != p.Version {
		r.log.Warn("policy item rejected", "seq", head.Seq, "machine", head.MachineID)
		r.itemError(kindPolicy, "policy_invalid")
		return nil
	}
	rec.headHash, rec.feedSeq = p.HeadHash, head.Seq
	if !r.dir.setPolicy(head.MachineID, rec) {
		return nil
	}
	machineID := head.MachineID
	return []func(){func() {
		_ = r.hub.sendToMachine(machineID, &controlv1.Envelope{Body: &controlv1.Envelope_Policy{
			Policy: &controlv1.Policy{Envelope: rec.envelope, FeedSeq: rec.feedSeq},
		}})
	}}
}

// parsePolicy reads the services of a canonical machine-policy envelope. The relay does not
// verify signatures here: the daemon does, and the relay only needs the coarse service checks.
func parsePolicy(machineID string, canonical []byte) (policyRec, error) {
	env, err := policy.DecodeEnvelope(canonical)
	if err != nil {
		return policyRec{}, err
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policyRec{}, err
	}
	var doc policy.MachinePolicy
	if policy.IsApprovalPayload(raw) {
		// Version 1 is published as the signed enrollment approval bundle; its genesis is the policy.
		var bundle policy.EnrollmentApproval
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return policyRec{}, err
		}
		doc = bundle.Genesis
	} else if err := json.Unmarshal(raw, &doc); err != nil {
		return policyRec{}, err
	}
	if doc.Type != policy.TypeMachinePolicy || doc.MachineID != machineID {
		return policyRec{}, errors.New("relay: policy is for another machine")
	}
	services := make(map[string]serviceInfo, len(doc.Services))
	for _, svc := range doc.Services {
		services[svc.Name] = serviceInfo{publicRoute: svc.PublicRoute}
	}
	return policyRec{version: doc.Version, envelope: canonical, services: services}, nil
}

func (r *Relay) applyCommand(head feedHead, raw []byte) []func() {
	// The subtype is "commandKind" for the same reason as changeKind.
	var p struct {
		CommandID string `json:"commandId"`
		Kind      string `json:"commandKind"`
		Version   string `json:"version"`
		Canceled  bool   `json:"canceled"`
	}
	if json.Unmarshal(raw, &p) != nil || p.CommandID == "" || head.MachineID == "" {
		return nil
	}
	if p.Canceled {
		// A canceled command leaves the pending list and is not sent to the machine, whatever its kind.
		machineID, id := head.MachineID, p.CommandID
		return []func(){func() { r.hub.finishCommand(machineID, id) }}
	}
	// Pending commands are state, not events: a command from the snapshot or the feed stays pending
	// until its CommandResult arrives, and is delivered on every control-stream connect.
	kind, ok := commandKind(p.Kind)
	if !ok {
		return nil
	}
	cmd := pendingCommand{id: p.CommandID, kind: kind, version: p.Version}
	machineID := head.MachineID
	return []func(){func() {
		r.hub.enqueueCommand(machineID, cmd)
		// The catch-up after a Welcome may have sent it already on this carrier; then it is not sent again.
		c, cmds := r.hub.commandsToSend(machineID, nil, cmd.id)
		for _, p := range cmds {
			_ = c.send(commandEnvelope(p))
		}
	}}
}

// commandEnvelope is the Command message for a pending command.
func commandEnvelope(p pendingCommand) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_Command{Command: &controlv1.Command{
		Id: p.id, Kind: p.kind, Version: p.version,
	}}}
}

// commandKind maps the command kind of the feed to the protocol enum.
func commandKind(s string) (controlv1.CommandKind, bool) {
	switch strings.ToUpper(s) {
	case "RESTART":
		return controlv1.CommandKind_COMMAND_KIND_RESTART, true
	case "UPDATE":
		return controlv1.CommandKind_COMMAND_KIND_UPDATE, true
	case "REMOVE":
		return controlv1.CommandKind_COMMAND_KIND_REMOVE, true
	}
	return controlv1.CommandKind_COMMAND_KIND_UNSPECIFIED, false
}

func (r *Relay) applyRouteAttach(head feedHead, raw []byte) []func() {
	var p struct {
		RouteID string `json:"routeId"`
		Service string `json:"service"`
		Port    uint32 `json:"port"`
	}
	if json.Unmarshal(raw, &p) != nil || p.RouteID == "" || head.MachineID == "" {
		return nil
	}
	rt := routeRec{id: p.RouteID, machineID: head.MachineID, service: p.Service, port: p.Port}
	r.dir.setRoute(rt)
	return []func(){func() {
		_ = r.hub.sendToMachine(rt.machineID, &controlv1.Envelope{Body: &controlv1.Envelope_RouteAttach{
			RouteAttach: &controlv1.RouteAttach{RouteId: rt.id, Service: rt.service, Port: rt.port},
		}})
	}}
}

func (r *Relay) applyRouteDetach(head feedHead, raw []byte) []func() {
	var p struct {
		RouteID string `json:"routeId"`
	}
	if json.Unmarshal(raw, &p) != nil || p.RouteID == "" || head.MachineID == "" {
		return nil
	}
	r.dir.removeRoute(p.RouteID, head.MachineID)
	routeID, machineID := p.RouteID, head.MachineID
	return []func(){func() {
		_ = r.hub.sendToMachine(machineID, &controlv1.Envelope{Body: &controlv1.Envelope_RouteDetach{
			RouteDetach: &controlv1.RouteDetach{RouteId: routeID},
		}})
		r.hub.cutPipes(func(pp *pipe) bool { return pp.routeID == routeID }, "route_detached")
		r.metrics.forgetRoute(routeID)
	}}
}

// applyMachineSettings stores the auto-update setting of a machine and pushes it to the machine when
// it is online. The autoUpdate key is required: a missing key is a bad item, not a default.
func (r *Relay) applyMachineSettings(head feedHead, raw []byte) []func() {
	var p struct {
		AutoUpdate *bool `json:"autoUpdate"`
	}
	if json.Unmarshal(raw, &p) != nil || p.AutoUpdate == nil || head.MachineID == "" {
		r.itemError(kindMachineSettings, "machine_settings_invalid")
		return nil
	}
	autoUpdate, machineID := *p.AutoUpdate, head.MachineID
	r.dir.setAutoUpdate(machineID, autoUpdate)
	msg := &controlv1.Envelope{Body: &controlv1.Envelope_MachineSettings{MachineSettings: &controlv1.MachineSettings{
		AutoUpdate: autoUpdate,
	}}}
	return []func(){func() { _ = r.hub.sendToMachine(machineID, msg) }}
}

// applyAccountRemoval queues a signed account-removal envelope for its machine. The removal stays pending,
// and is sent when the machine is online and again on every Welcome, until the daemon reports a result for
// its removalId or the removal expires (PROTOCOL.md 12.1a, T-B2 follow-ups). The relay neither verifies
// nor reads the document; the envelope bytes are forwarded as received.
func (r *Relay) applyAccountRemoval(head feedHead, raw []byte) []func() {
	var p struct {
		RemovalID string          `json:"removalId"`
		Envelope  json.RawMessage `json:"envelope"`
		ExpiresAt string          `json:"expiresAt"`
	}
	if json.Unmarshal(raw, &p) != nil {
		r.log.Warn("account removal item rejected", "seq", head.Seq, "code", "account_removal_invalid")
		r.itemError(kindAccountRemoval, "account_removal_invalid")
		return nil
	}
	expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if head.MachineID == "" || p.RemovalID == "" || err != nil || !isJSONObject(p.Envelope) {
		r.log.Warn("account removal item rejected", "seq", head.Seq, "code", "account_removal_invalid")
		r.itemError(kindAccountRemoval, "account_removal_invalid")
		return nil
	}
	if !time.Now().Before(expires) {
		return nil
	}
	machineID := head.MachineID
	doc := []byte(p.Envelope)
	r.dir.setPendingRemoval(machineID, pendingRemoval{removalID: p.RemovalID, seq: head.Seq, document: doc, expiresAt: expires})
	msg := &controlv1.Envelope{Body: &controlv1.Envelope_AccountRemoval{AccountRemoval: &controlv1.AccountRemovalOut{
		Document: doc,
	}}}
	return []func(){func() { _ = r.hub.sendToMachine(machineID, msg) }}
}

// applyAccountConfirm forwards a shared-server account confirmation to its machine. It is not queued: the
// confirmation lasts two minutes, so an offline machine simply lets it expire on the server.
func (r *Relay) applyAccountConfirm(head feedHead, raw []byte) []func() {
	var p struct {
		ConfirmationID string `json:"confirmationId"`
		UserID         string `json:"userId"`
		GrantID        string `json:"grantId"`
		Account        string `json:"account"`
		ExpiresAt      string `json:"expiresAt"`
	}
	if json.Unmarshal(raw, &p) != nil {
		r.log.Warn("account confirm item rejected", "seq", head.Seq, "code", "account_confirm_invalid")
		r.itemError(kindAccountConfirm, "account_confirm_invalid")
		return nil
	}
	expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if head.MachineID == "" || p.ConfirmationID == "" || p.Account == "" || err != nil {
		r.log.Warn("account confirm item rejected", "seq", head.Seq, "code", "account_confirm_invalid")
		r.itemError(kindAccountConfirm, "account_confirm_invalid")
		return nil
	}
	if !time.Now().Before(expires) {
		return nil
	}
	machineID := head.MachineID
	msg := &controlv1.Envelope{Body: &controlv1.Envelope_AccountCreateConfirm{AccountCreateConfirm: &controlv1.AccountCreateConfirm{
		ConfirmationId: p.ConfirmationID, UserId: p.UserID, GrantId: p.GrantID, Account: p.Account,
		ExpiresAt: timestamppb.New(expires),
	}}}
	return []func(){func() { _ = r.hub.sendToMachine(machineID, msg) }}
}

// isJSONObject reports whether b is a JSON object, ignoring surrounding white space.
func isJSONObject(b []byte) bool {
	t := bytes.TrimSpace(b)
	return len(t) > 0 && t[0] == '{'
}

// snapshotLimit bounds one snapshot body. A snapshot is current state, not history.
const snapshotLimit = 64 << 20

// snapshotMaxDelay caps the retry backoff while connect-api has no snapshot.
const snapshotMaxDelay = 30 * time.Second

// snapshotDoc is connect-api's current state at sequence Seq (PROTOCOL.md section 12.1, S4).
type snapshotDoc struct {
	Seq   uint64            `json:"seq"`
	Items []json.RawMessage `json:"items"`
}

// bootFromSnapshot loads the current state before the relay admits any client. It applies every
// snapshot item, sets the feed cursor to the snapshot sequence and reports true. It retries with
// backoff until the snapshot is available or ctx ends, and then reports false.
func (r *Relay) bootFromSnapshot(ctx context.Context) bool {
	delay := time.Second
	for {
		doc, code, err := r.fetchSnapshot(ctx)
		if ctx.Err() != nil {
			return false
		}
		if err == nil {
			for _, raw := range doc.Items {
				r.applySnapshotItem(raw)
			}
			r.dir.setSeq(doc.Seq)
			r.metrics.snapshotLoads.Inc("ok")
			r.snapshotItems.Store(int64(len(doc.Items)))
			r.log.Info("snapshot applied", "seq", doc.Seq, "items", len(doc.Items))
			return true
		}
		r.metrics.snapshotLoads.Inc(metricLabel(code))
		r.log.Warn("snapshot not applied", "code", code, "retry_in", delay.String())
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		if delay < snapshotMaxDelay {
			delay *= 2
		}
	}
}

// fetchSnapshot reads GET /internal/snapshot. It returns a stable code with the error; neither
// includes the response body.
func (r *Relay) fetchSnapshot(ctx context.Context) (snapshotDoc, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.FeedURL+"/internal/snapshot", nil)
	if err != nil {
		return snapshotDoc{}, "snapshot_request_invalid", err
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return snapshotDoc{}, "snapshot_unavailable", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return snapshotDoc{}, "snapshot_status_" + strconv.Itoa(resp.StatusCode), fmt.Errorf("snapshot status %d", resp.StatusCode)
	}
	var doc snapshotDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, snapshotLimit)).Decode(&doc); err != nil {
		return snapshotDoc{}, "snapshot_invalid", errors.New("snapshot body")
	}
	return doc, "", nil
}

// applySnapshotItem applies one snapshot item through the feed dispatcher. The sequence guard does
// not apply here: snapshot items may carry a sequence at or below the snapshot sequence.
func (r *Relay) applySnapshotItem(raw json.RawMessage) {
	var head feedHead
	if err := json.Unmarshal(raw, &head); err != nil {
		r.itemError("unknown", "item_invalid")
		return
	}
	if head.Kind == "policy" {
		// A snapshot item carries the snapshot position, not the one the version was accepted at (see policyRec.feedSeq).
		head.Seq = 0
	}
	for _, fn := range r.dispatchFeed(head, raw) {
		fn()
	}
}

// accessViewItem is one owner's view as GET /internal/access-views answers it (PROTOCOL.md 12.1 S6, 12.17).
type accessViewItem struct {
	OwnerUserID string            `json:"ownerUserId"`
	Version     uint64            `json:"version"`
	Entries     []accessEntryItem `json:"entries"`
}

type accessEntryItem struct {
	MachineID     string              `json:"machineId"`
	MachineName   string              `json:"machineName"`
	NoiseKey      string              `json:"noiseKey"`
	GenesisPolicy string              `json:"genesisPolicy"`
	GrantID       string              `json:"grantId"`
	Services      []accessServiceItem `json:"services"`
}

type accessServiceItem struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     uint32 `json:"port"`
	Enabled  *bool  `json:"enabled"`
}

// applyAccessChange is the one function that applies an access change (PROTOCOL.md 12.15). A cleared item lifts the change.
// Any other item is stored, sets the admission state it implies, and returns its side effects: the streams it ends, the
// carriers it drops, and the one control message it sends (a Revocation for keys and grants, a Reduction for the policy
// reductions, none for disabled users and removed machines). Global key changes go to every online machine.
func (r *Relay) applyAccessChange(head feedHead, raw []byte) []func() {
	// The subtype is "changeKind". The envelope key "kind" is always the feed kind, so it is not used for the subtype.
	var p struct {
		ChangeID          string          `json:"changeId"`
		Kind              string          `json:"changeKind"`
		Cleared           bool            `json:"cleared"`
		UserID            string          `json:"userId"`
		GrantID           string          `json:"grantId"`
		KeyID             string          `json:"keyId"`
		Target            string          `json:"target"`
		Reason            string          `json:"reason"`
		RevokedAtChainSeq uint64          `json:"revokedAtChainSeq"`
		RevokedAtHeadHash string          `json:"revokedAtHeadHash"`
		KeyRevocation     json.RawMessage `json:"keyRevocation"`
		ServerTime        string          `json:"serverTime"`
	}
	if json.Unmarshal(raw, &p) != nil || p.ChangeID == "" {
		r.itemError(kindAccessChange, "access_change_invalid")
		return nil
	}
	if p.Cleared {
		if rec, ok := r.dir.dropChange(p.ChangeID); ok {
			r.metrics.accessChanges.Inc(changeKindLabel(rec.kind), "cleared")
		}
		return nil
	}
	at, err := time.Parse(time.RFC3339, p.ServerTime)
	rec := changeRec{
		id: p.ChangeID, seq: head.Seq, kind: p.Kind, machineID: head.MachineID, userID: p.UserID, grantID: p.GrantID,
		keyID: p.KeyID, target: p.Target, reason: p.Reason, chainSeq: p.RevokedAtChainSeq, headHash: p.RevokedAtHeadHash,
		envelope: []byte(p.KeyRevocation), serverTime: at,
	}
	if err != nil || !validChange(rec) {
		r.log.Warn("access change rejected", "seq", head.Seq, "code", "access_change_invalid")
		r.itemError(kindAccessChange, "access_change_invalid")
		return nil
	}
	r.dir.putChange(rec)
	r.metrics.accessChanges.Inc(changeKindLabel(rec.kind), "applied")
	return r.changeEffects(rec)
}

// changeKindLabel keeps a change kind to the known kinds.
func changeKindLabel(kind string) string {
	return promtext.OneOf(kind, accesschange.Kinds...)
}

// validChange reports whether a change names what its kind needs. The relay checks shape only; the machine checks
// the signed documents.
func validChange(rec changeRec) bool {
	switch rec.kind {
	case accesschange.KindDeviceKey, accesschange.KindSessionKey:
		return rec.keyID != "" && rec.userID != ""
	case accesschange.KindGrantRevoked, accesschange.KindGrantExpired:
		return rec.grantID != "" && rec.machineID != ""
	case accesschange.KindUserDisabled, accesschange.KindAdminRemoved:
		return rec.userID != ""
	case accesschange.KindMachineRemoved:
		return rec.machineID != ""
	}
	return isPolicyChange(rec.kind) && rec.machineID != ""
}

// isPolicyChange reports whether a change kind is one of the owner's policy reductions.
func isPolicyChange(kind string) bool {
	return accesschange.IsPolicyReduction(kind)
}

// changeEffects returns the side effects of one access change (see applyAccessChange).
func (r *Relay) changeEffects(rec changeRec) []func() {
	switch rec.kind {
	case accesschange.KindMachineRemoved:
		machineID := rec.machineID
		return []func(){func() {
			r.metrics.forgetMachine(machineID)
			r.hub.dropMachine(machineID)
			r.hub.cutPipes(func(pp *pipe) bool {
				return pp.machineID == machineID || (pp.clientCarrier != nil && pp.clientCarrier.machineID == machineID)
			}, goodbyeRemoved)
		}}
	case accesschange.KindUserDisabled:
		user := rec.userID
		return []func(){func() {
			r.hub.dropCarriers(func(c *carrier) bool { return c.client == clientCLI && c.userID == user }, goodbyeUserDisabled)
			r.hub.cutPipes(func(pp *pipe) bool { return pp.userID == user }, goodbyeUserDisabled)
		}}
	case accesschange.KindAdminRemoved:
		// A former administrator's streams under the "admin" pseudo-grant end on every machine; their own grants and the
		// owner's streams stay. The daemons get the new directory proof now, so their principals indexes drop the person
		// without waiting for the held snapshot to go stale (PROTOCOL.md 12.28).
		match := adminPipesOf(rec.userID)
		return []func(){func() {
			r.hub.cutPipes(match, goodbyeReduced)
			r.pushDirectoryProof()
		}}
	}
	// A browser stream whose key ended with the owner's rights is cut as "reduced", the reason the browser shows.
	reason := goodbyeRevoked
	if isPolicyChange(rec.kind) || rec.reason == "rights_reduced" {
		reason = goodbyeReduced
	}
	match := r.changeMatch(rec)
	msg := changeMessage(rec)
	machineID, keyID, user := rec.machineID, rec.keyID, rec.userID
	return []func(){func() {
		if match != nil {
			r.hub.cutPipes(match, reason)
		}
		if rec.kind == accesschange.KindDeviceKey || rec.kind == accesschange.KindSessionKey {
			r.hub.dropCarriers(func(c *carrier) bool { return c.keyID == keyID && c.userID == user }, goodbyeRevoked)
		}
		switch {
		case machineID != "":
			_ = r.hub.sendToMachine(machineID, msg)
		default:
			for _, id := range r.hub.onlineMachines() {
				_ = r.hub.sendToMachine(id, msg)
			}
		}
	}}
}

// changeMatch returns which open data streams of the machines a change ends, or nil when it ends none the relay can
// identify. The relay knows the machine, service, route, requester, key, grant and pseudo-grant of a stream, but not the SSH
// account: the daemon cuts per-account sessions (remove_grantee_account), and the Portal-certificate and shared-server switches
// are decided by the daemon's principals and account checks.
func (r *Relay) changeMatch(rec changeRec) func(*pipe) bool {
	machineID := rec.machineID
	switch rec.kind {
	case accesschange.KindDeviceKey, accesschange.KindSessionKey:
		keyID, user := rec.keyID, rec.userID
		return func(pp *pipe) bool { return pp.keyID == keyID && pp.userID == user }
	case accesschange.KindGrantRevoked, accesschange.KindGrantExpired:
		grant := rec.grantID
		return func(pp *pipe) bool { return pp.grantID == grant }
	case accesschange.KindDisableSSH:
		return func(p *pipe) bool { return p.machineID == machineID && p.kind == controlv1.StreamHeader_KIND_SSH }
	case accesschange.KindRemoveService, accesschange.KindUnpublishRoute:
		routes := routeIDsOfService(r.dir.routesOf(machineID), rec.target)
		service := rec.target
		remove := rec.kind == accesschange.KindRemoveService
		return func(p *pipe) bool {
			if p.machineID != machineID {
				return false
			}
			if p.kind == controlv1.StreamHeader_KIND_HTTP_ROUTE {
				return routes[p.routeID]
			}
			return remove && p.kind == controlv1.StreamHeader_KIND_FORWARD && p.service == service
		}
	case accesschange.KindDisableAdmins:
		return func(p *pipe) bool { return p.machineID == machineID && p.grantID == adminGrant }
	}
	return nil
}

// adminPipesOf matches the open streams one user holds under the "admin" pseudo-grant, on any machine.
func adminPipesOf(user string) func(*pipe) bool {
	return func(p *pipe) bool { return p.userID == user && p.grantID == adminGrant }
}

// changeMessage is the control message a change sends its machine: a Revocation for the key and grant kinds (the daemon
// keeps them as its revoked list), a Reduction for the policy reductions, and none for the others.
func changeMessage(rec changeRec) *controlv1.Envelope {
	switch {
	case isPolicyChange(rec.kind):
		return &controlv1.Envelope{Body: &controlv1.Envelope_Reduction{Reduction: reductionMsg(rec)}}
	case rec.kind == accesschange.KindDeviceKey, rec.kind == accesschange.KindSessionKey,
		rec.kind == accesschange.KindGrantRevoked, rec.kind == accesschange.KindGrantExpired:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Revocations{Revocations: &controlv1.Revocations{
			Seq: rec.seq, Items: []*controlv1.Revocation{revocationMsg(rec)},
		}}}
	}
	return nil
}

// revocationMsg converts a key or grant change to the daemon's Revocation. A session key is a device key to the daemon.
func revocationMsg(rec changeRec) *controlv1.Revocation {
	m := &controlv1.Revocation{
		Seq: rec.seq, Kind: "device_key", SubjectId: rec.keyID,
		RevokedAtChainSeq: rec.chainSeq, RevokedAtHeadHash: rec.headHash, KeyRevocation: rec.envelope,
	}
	if rec.kind == accesschange.KindGrantRevoked || rec.kind == accesschange.KindGrantExpired {
		m.Kind, m.GrantId, m.SubjectId = "grant", rec.grantID, rec.grantID
	}
	return m
}

// reductionMsg converts a policy reduction to its control message.
func reductionMsg(rec changeRec) *controlv1.Reduction {
	return &controlv1.Reduction{Seq: rec.seq, Kind: rec.kind, Target: rec.target, ServerTime: timestamppb.New(rec.serverTime)}
}

// routeIDsOfService returns the IDs of the routes that publish service.
func routeIDsOfService(routes []routeRec, service string) map[string]bool {
	ids := map[string]bool{}
	for _, rt := range routes {
		if rt.service == service {
			ids[rt.id] = true
		}
	}
	return ids
}

// accessViewProto converts an access_view item to its control message. Keys are checked for their
// size; an entry that fails is an error for the whole view, so a partial view is never stored.
func accessViewProto(p accessViewItem) (*controlv1.AccessView, error) {
	view := &controlv1.AccessView{Version: p.Version, Entries: make([]*controlv1.AccessEntry, 0, len(p.Entries))}
	for _, e := range p.Entries {
		noise, err := policy.DecodeBase64URL(e.NoiseKey)
		if err != nil || len(noise) != 32 {
			return nil, errors.New("relay: access entry noise key")
		}
		var genesis []byte
		if e.GenesisPolicy != "" {
			genesis, err = policy.DecodeBase64URL(e.GenesisPolicy)
			if err != nil {
				return nil, errors.New("relay: access entry genesis policy")
			}
		}
		services := make([]*controlv1.AccessService, 0, len(e.Services))
		for _, s := range e.Services {
			// A service without the enabled key is enabled.
			enabled := s.Enabled == nil || *s.Enabled
			services = append(services, &controlv1.AccessService{Name: s.Name, Protocol: s.Protocol, Port: s.Port, Enabled: &enabled})
		}
		view.Entries = append(view.Entries, &controlv1.AccessEntry{
			MachineId: e.MachineID, MachineName: e.MachineName, NoiseKey: noise, GenesisPolicy: genesis,
			GrantId: e.GrantID, Services: services,
		})
	}
	return view, nil
}
