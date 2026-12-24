package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// DenyUndoWindow is how long a denial can be taken back by its decider (10 s). The requester's denial notification
// waits for the window to end, so an undo never reaches the requester.
const DenyUndoWindow = 10 * time.Second

// DenialFinalizeInterval is how often the final-decision job looks for denials whose window has ended.
const DenialFinalizeInterval = 5 * time.Second

// deniedNotifyID is the notification ID of a denial. The undo deletes the outbox row with this ID.
func deniedNotifyID(requestID uuid.UUID) string {
	return notifybridge.TopicAccessDecided + ":" + requestID.String() + ":DENIED"
}

// RequestTTL is how long a pending request waits for an answer (24 h).
const RequestTTL = 24 * time.Hour

// DefaultRequestDuration is used when the requester does not choose (4 h).
const DefaultRequestDuration = 4 * time.Hour

// Bounds of durationSec in seconds: at least a minute, at most 366 days (Portal's notification range).
const (
	minDurationSec = 60
	maxDurationSec = 366 * 24 * 60 * 60
)

var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func requestJSON(r pending.AccessRequest) map[string]any {
	out := map[string]any{
		"id":              r.ID.String(),
		"machineId":       r.MachineID.String(),
		"requesterUserId": r.RequesterUserID.String(),
		"deviceKeyId":     r.DeviceKeyID.String(),
		"permissions":     stringsOrEmpty(r.Permissions),
		"sshAccounts":     stringsOrEmpty(r.SSHAccounts),
		"reason":          r.Reason,
		"status":          r.Status,
		"expiresAt":       r.ExpiresAt.Time,
		"createdAt":       r.CreatedAt.Time,
		"durationSec":     nil,
		"decidedAt":       timeOrNil(r.DecidedAt),
		"grantId":         nil,
	}
	if r.DurationSec.Valid {
		out["durationSec"] = r.DurationSec.Int32
	}
	if r.GrantID.Valid {
		out["grantId"] = r.GrantID.UUID.String()
	}
	return out
}

func validPermissions(perms []string) bool {
	if len(perms) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range perms {
		if !slices.Contains(allPerms, p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// createRequest handles POST /requests. The request is bound to one of the caller's device keys.
func (s *Server) createRequest(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		MachineID   string          `json:"machineId"`
		Permissions []string        `json:"permissions"`
		SSHAccounts []string        `json:"sshAccounts"`
		DurationSec json.RawMessage `json:"durationSec"`
		Reason      string          `json:"reason"`
		DeviceKeyID string          `json:"deviceKeyId"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	machineID, err := uuid.Parse(body.MachineID)
	if err != nil {
		s.fail(w, unprocessable("machine_id", "machineId must be a UUID"))
		return
	}
	if err := s.rateLimited("request:"+p.UserID.String(), 10, time.Hour); err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, machineID, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if a.owner {
		s.fail(w, unprocessable("owner_has_access", "the owner does not need to request access"))
		return
	}
	if !validPermissions(body.Permissions) {
		s.fail(w, unprocessable("permissions", "permissions must be a non-empty set of VIEW, FORWARD, SSH"))
		return
	}
	for _, acc := range body.SSHAccounts {
		if !accountRe.MatchString(acc) {
			s.fail(w, unprocessable("ssh_account", "invalid account name"))
			return
		}
	}
	duration, err := parseDuration(body.DurationSec)
	if err != nil {
		s.fail(w, err)
		return
	}
	// The duration counts from the approval, so the grant ends at this time at the earliest (PROTOCOL.md 12.29).
	asked := s.now()
	var end *time.Time
	if duration.Valid {
		t := asked.Add(time.Duration(duration.Int32) * time.Second)
		end = &t
	}
	if !a.wouldGain(body.Permissions, end, asked) {
		s.fail(w, conflict("already_granted", "the permissions are already granted for at least that long"))
		return
	}
	n := utf8.RuneCountInString(body.Reason)
	if n < 1 || n > 280 {
		s.fail(w, unprocessable("reason", "reason must be 1..280 characters"))
		return
	}
	deviceKeyID, err := uuid.Parse(body.DeviceKeyID)
	if err != nil {
		s.fail(w, unprocessable("device_key_unknown", "deviceKeyId must be a UUID"))
		return
	}
	ctx := r.Context()
	var out pending.AccessRequest
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		key, err := q.GetDeviceKey(ctx, deviceKeyID)
		if err != nil || key.UserID != p.UserID || key.RevokedAt.Valid {
			if err != nil && !noRows(err) {
				return internalErr(err)
			}
			return unprocessable("device_key_unknown", "deviceKeyId is not an active key of the caller")
		}
		// The approver can only bind a grant to an Ed25519 device key (requesterDevice.publicKey), so
		// passkeys, which never open data streams, cannot make requests.
		if key.Kind == "PASSKEY" || len(key.PublicKey) != ed25519.PublicKeySize {
			return unprocessable("device_key_unsupported", "requests are made from a CLI or machine device key")
		}
		open, err := q.ListOpenPendingDecisions(ctx, db.ListOpenPendingDecisionsParams{
			Kind: pending.KindAccessRequest, UserID: p.UserID, Now: pgTimestamp(s.now()), MaxRows: 200,
		})
		if err != nil {
			return internalErr(err)
		}
		for _, pr := range open {
			if pr.MachineID.UUID == machineID {
				return conflict("request_pending", "a request for this machine is already pending")
			}
		}
		now := s.now()
		var dur *int32
		if duration.Valid {
			dur = &duration.Int32
		}
		row, err := pending.Create(ctx, q, pending.New{
			Kind: pending.KindAccessRequest, UserID: p.UserID, MachineID: machineID, Now: now,
			ExpiresAt: now.Add(RequestTTL),
			Body: pending.AccessBody{
				DeviceKeyID: deviceKeyID, Permissions: body.Permissions, SSHAccounts: nilToEmpty(body.SSHAccounts),
				DurationSec: dur, Reason: body.Reason,
			},
		})
		if err != nil {
			return internalErr(err)
		}
		req, err := pending.AccessRequestOf(row)
		if err != nil {
			return internalErr(err)
		}
		out = req
		if err := s.audit(ctx, q, p.UserID, &machineID, "request.created", req.ID.String(), map[string]any{"permissions": body.Permissions}); err != nil {
			return err
		}
		return s.notifyApprovers(ctx, q, a.machine, req, p.UserID, key)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.requestOut(r, out))
}

func nilToEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// parseDuration reads durationSec: absent means the default, null means permanent.
func parseDuration(raw json.RawMessage) (pgtype.Int4, error) {
	if len(raw) == 0 {
		return pgtype.Int4{Int32: int32(DefaultRequestDuration / time.Second), Valid: true}, nil
	}
	if string(raw) == "null" {
		return pgtype.Int4{}, nil
	}
	var v int
	if err := json.Unmarshal(raw, &v); err != nil {
		return pgtype.Int4{}, unprocessable("duration", "durationSec must be a number or null")
	}
	// Portal shows durations from 60 s to 366 days; longer or shorter values would be dropped there.
	if v < minDurationSec || v > maxDurationSec {
		return pgtype.Int4{}, unprocessable("duration", "durationSec must be 60 to 31622400 or null")
	}
	return pgtype.Int4{Int32: int32(v), Valid: true}, nil
}

// approverUserIDs returns who is notified about a request: the owner, and for lab machines the
// users of the currently pinned signer keys.
func (s *Server) approverUserIDs(ctx context.Context, q *db.Queries, m db.Machine) ([]uuid.UUID, error) {
	out := []uuid.UUID{m.OwnerUserID}
	if m.Kind != kindLab {
		return out, nil
	}
	grants, err := q.ListGrantsForMachine(ctx, m.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	st, _, err := s.currentState(ctx, q, m, grants)
	if err != nil {
		return nil, err
	}
	// Pinned signers are user chains, so the approvers are the users named by the signer set.
	for _, sg := range st.Signers {
		u, err := uuid.Parse(sg.UserID)
		if err != nil {
			return nil, internalErr(err)
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out, nil
}

// notifyApprovers queues one event per approver, each with its own deny action token (D4).
func (s *Server) notifyApprovers(ctx context.Context, q *db.Queries, m db.Machine, req pending.AccessRequest, requester uuid.UUID, device db.UserDeviceKey) error {
	recipients, err := s.approverUserIDs(ctx, q, m)
	if err != nil {
		return err
	}
	for _, rc := range recipients {
		if rc == requester {
			continue
		}
		token, jti, err := s.issueActionToken(req.ID, rc, req.ExpiresAt.Time)
		if err != nil {
			return internalErr(err)
		}
		if err := q.InsertActionToken(ctx, db.InsertActionTokenParams{
			Jti: jti, RequestID: req.ID, RecipientUserID: rc, Action: "deny", ExpiresAt: req.ExpiresAt,
		}); err != nil {
			return internalErr(err)
		}
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
			ID:        notifybridge.TopicAccessRequest + ":" + req.ID.String() + ":" + rc.String(),
			Topic:     notifybridge.TopicAccessRequest,
			Recipient: rc.String(),
			Data: map[string]any{
				"requestId": req.ID.String(), "machineId": m.ID.String(), "machineName": m.Name,
				"requesterUserId": requester.String(), "permissions": req.Permissions,
				"durationSec": durationValue(req), "reason": req.Reason, "expiresAt": req.ExpiresAt.Time,
				"requesterDevice": requesterDeviceJSON(device),
			},
			Actions: []notifybridge.Action{{
				ID: "deny", Method: "POST", URL: s.cfg.PublicAPIBase + "/requests/" + req.ID.String() + "/deny", Token: token,
			}},
		}); err != nil {
			return internalErr(err)
		}
	}
	return nil
}

func durationValue(req pending.AccessRequest) any {
	if !req.DurationSec.Valid {
		return nil
	}
	return req.DurationSec.Int32
}

// listRequests handles GET /requests?role=incoming|outgoing.
func (s *Server) listRequests(w http.ResponseWriter, r *http.Request, p principal) {
	q := s.st.Queries()
	ctx := r.Context()
	role := r.URL.Query().Get("role")
	var items []map[string]any
	switch role {
	case "outgoing":
		rows, err := q.ListPendingDecisionsOf(ctx, db.ListPendingDecisionsOfParams{Kind: pending.KindAccessRequest, UserID: p.UserID, MaxRows: 200})
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		if items, err = s.requestItems(r, rows); err != nil {
			s.fail(w, internalErr(err))
			return
		}
	case "incoming":
		rows, err := q.ListIncomingAccessRequests(ctx, db.ListIncomingAccessRequestsParams{UserID: p.UserID, IsAdmin: p.Admin, MaxRows: 200})
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		if items, err = s.requestItems(r, rows); err != nil {
			s.fail(w, internalErr(err))
			return
		}
	default:
		s.fail(w, badRequest("role", "role must be incoming or outgoing"))
		return
	}
	if items == nil {
		items = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) requestItems(r *http.Request, rows []db.PendingDecision) ([]map[string]any, error) {
	reqs, err := pending.AccessRequestsOf(rows)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, s.requestOut(r, req))
	}
	return out, nil
}

// getAccessRequest reads one access request. pending.ErrNotPending is never returned; a missing row is pgx.ErrNoRows.
func getAccessRequest(ctx context.Context, q *db.Queries, id uuid.UUID) (pending.AccessRequest, error) {
	row, err := pending.Get(ctx, q, pending.KindAccessRequest, id)
	if err != nil {
		return pending.AccessRequest{}, err
	}
	return pending.AccessRequestOf(row)
}

// decidedAccessRequest converts the result of a pending step on an access request. A step that found the request no
// longer open is the conflict request_not_pending.
func decidedAccessRequest(row db.PendingDecision, err error) (pending.AccessRequest, error) {
	if errors.Is(err, pending.ErrNotPending) {
		return pending.AccessRequest{}, conflict("request_not_pending", "the request was already decided")
	}
	if err != nil {
		return pending.AccessRequest{}, internalErr(err)
	}
	req, err := pending.AccessRequestOf(row)
	if err != nil {
		return pending.AccessRequest{}, internalErr(err)
	}
	return req, nil
}

// requesterDeviceJSON describes the device key a request names (PROTOCOL.md 12.1a, requesterDevice):
// the key ID the grant's deviceKey must equal, the raw Ed25519 public key, the six-word fingerprint
// of that key (the same encoding as machineWords), and the device's label, which the approver sees
// next to the words. The approver's CLI and the dashboard compute the deviceKey binding from keyId
// and publicKey.
func requesterDeviceJSON(key db.UserDeviceKey) map[string]any {
	return map[string]any{
		"keyId":     policy.KeyIDFor(key.PublicKey),
		"publicKey": policy.EncodeBase64URL(key.PublicKey),
		"words":     joinWords(wordlist.Fingerprint(key.PublicKey)),
		"label":     key.Label,
	}
}

// requestOut is the wire shape of an AccessRequest: requestJSON plus the names, requesterDevice and
// grantEndsAt. The approver binds the grant to the requester's device key.
func (s *Server) requestOut(r *http.Request, row pending.AccessRequest) map[string]any {
	ctx := r.Context()
	q := s.st.Queries()
	out := requestJSON(row)
	out["requesterDevice"] = nil
	if key, err := q.GetDeviceKey(ctx, row.DeviceKeyID); err == nil {
		out["requesterDevice"] = requesterDeviceJSON(key)
	}
	// The grant's end time once approved; null while pending, denied, or for a permanent grant.
	out["grantEndsAt"] = nil
	if row.GrantID.Valid {
		if g, err := q.GetGrant(ctx, row.GrantID.UUID); err == nil && g.ExpiresAt.Valid {
			out["grantEndsAt"] = g.ExpiresAt.Time
		}
	}
	// Names and the requester's chain root, so the approver can show who asks and the grant can pin the root.
	out["requesterName"] = s.userName(ctx, q, row.RequesterUserID)
	out["requesterChainRootKeyId"] = nil
	if rows, err := q.ListDeviceKeysForUser(ctx, row.RequesterUserID); err == nil {
		if rootID, ok := chainRootKeyID(rows); ok {
			out["requesterChainRootKeyId"] = rootID
		}
	}
	out["machineName"] = ""
	if m, err := q.GetMachine(ctx, row.MachineID); err == nil {
		out["machineName"] = m.Name
	}
	out["decidedByName"] = nil
	if row.DecidedByID.Valid {
		out["decidedByName"] = s.userName(ctx, q, row.DecidedByID.UUID)
	}
	// The end of the undo window, while a denial can still be taken back. Null otherwise.
	out["undoUntil"] = nil
	if row.Status == "DENIED" && row.UndoUntil.Valid && !row.UndoneAt.Valid && row.UndoUntil.Time.After(s.now()) {
		out["undoUntil"] = row.UndoUntil.Time
	}
	return out
}

// loadRequestForDecision reads a request and the machine, and decides whether the caller may approve.
func (s *Server) loadRequestForDecision(q *db.Queries, r *http.Request, id uuid.UUID) (pending.AccessRequest, db.Machine, error) {
	req, err := getAccessRequest(r.Context(), q, id)
	if err != nil {
		if noRows(err) {
			return pending.AccessRequest{}, db.Machine{}, notFound()
		}
		return pending.AccessRequest{}, db.Machine{}, internalErr(err)
	}
	m, err := q.GetMachine(r.Context(), req.MachineID)
	if err != nil {
		return pending.AccessRequest{}, db.Machine{}, internalErr(err)
	}
	return req, m, nil
}

// approveRequest handles POST /requests/{id}/approve. The body is a signed policy version with the grant that
// answers the request (matchRequestGrant). Verification is the same as for
// a policy upload; the request is then decided in the same transaction.
func (s *Server) approveRequest(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Policy json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Policy) == 0 {
		s.fail(w, badRequest("body_json", "policy is required"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Policy)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	ctx := r.Context()
	var out pending.AccessRequest
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		req, m, err := s.loadRequestForDecision(q, r, id)
		if err != nil {
			return err
		}
		if !isOwner(m, p.UserID) && (!p.Admin || m.Kind != kindLab) {
			return forbidden("not_a_signer")
		}
		if req.Status != "PENDING" {
			return conflict("request_not_pending", "the request was already decided")
		}
		now := s.now()
		if !req.ExpiresAt.Time.After(now) {
			return conflict("request_expired", "the request expired")
		}
		key, err := q.GetDeviceKey(ctx, req.DeviceKeyID)
		if err != nil {
			return internalErr(err)
		}
		if len(key.PublicKey) != ed25519.PublicKeySize {
			return unprocessable("device_key_unsupported", "the request names a key that cannot hold a grant")
		}
		grants, err := q.ListGrantsForMachine(ctx, m.ID)
		if err != nil {
			return internalErr(err)
		}
		var doc policy.MachinePolicy
		payload, err := policy.DecodeBase64URL(env.Payload)
		if err != nil {
			return unprocessable("payload_encoding", "payload is not base64url")
		}
		if err := json.Unmarshal(payload, &doc); err != nil {
			return unprocessable("document_invalid", "payload is not a machine policy")
		}
		// What was taken from the requester since the last version is not theirs to keep.
		removed, err := activeRemovedAccounts(ctx, q, m.ID)
		if err != nil {
			return internalErr(err)
		}
		gid, err := matchRequestGrant(doc, req, policy.KeyIDFor(key.PublicKey), removed.held(grants), now)
		if err != nil {
			return err
		}
		if _, err := s.acceptPolicy(ctx, q, p, m.ID, env, map[string]uuid.UUID{gid.String(): req.ID}); err != nil {
			return err
		}
		decided, err := decidedAccessRequest(pending.Decide(ctx, q, pending.KindAccessRequest, req.ID, pending.StatusApproved,
			p.UserID, pending.AccessOutcome{GrantID: gid}, now))
		if err != nil {
			return err
		}
		out = decided
		if err := s.audit(ctx, q, p.UserID, &m.ID, "request.approved", req.ID.String(), map[string]any{"grantId": gid.String()}); err != nil {
			return err
		}
		until, err := grantUntil(ctx, q, gid)
		if err != nil {
			return internalErr(err)
		}
		return s.notifyDecided(ctx, q, req, "APPROVED", uuid.NullUUID{UUID: p.UserID, Valid: true}, until)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.requestOut(r, out))
}

// matchRequestGrant finds the grant in doc that answers the request. SSH is answered by the requester's share, everything
// else by a new grant for the requesting device.
func matchRequestGrant(doc policy.MachinePolicy, req pending.AccessRequest, keyID string, before []db.MachineGrant, now time.Time) (uuid.UUID, error) {
	if slices.Contains(req.Permissions, permSSH) {
		return matchShare(doc, req, before, now)
	}
	return matchDeviceGrant(doc, req, keyID, before, now)
}

// matchShare finds the share that answers a request for SSH (PROTOCOL.md 12.32). A login works only through a grant
// bound to no device, because the web terminal connects with a key of its own. The share may be new or the one the
// requester already has. It names at least one account, and it gives nothing beyond the request and what the
// requester's shares gave before.
func matchShare(doc policy.MachinePolicy, req pending.AccessRequest, before []db.MachineGrant, now time.Time) (uuid.UUID, error) {
	perms := append([]string{permVIEW}, req.Permissions...)
	accounts := slices.Clone(req.SSHAccounts)
	// A request that names no account leaves the choice to the approver.
	anyAccount := len(req.SSHAccounts) == 0
	forever := !req.DurationSec.Valid
	limit := now.Add(time.Duration(req.DurationSec.Int32) * time.Second)
	for _, g := range before {
		if !grantActive(g, now) || g.DeviceKeyID.Valid || !g.GranteeUserID.Valid || g.GranteeUserID.UUID != req.RequesterUserID {
			continue
		}
		perms = append(perms, g.Permissions...)
		accounts = append(accounts, g.SshAccounts...)
		if !g.ExpiresAt.Valid {
			forever = true
		} else if g.ExpiresAt.Time.After(limit) {
			limit = g.ExpiresAt.Time
		}
	}
	check := func(g policy.Grant) error {
		switch {
		case len(g.SSHAccounts) == 0:
			return unprocessable("grant_mismatch", "the share names no SSH account")
		case !subset(g.Permissions, perms):
			return unprocessable("grant_mismatch", "permissions exceed the request")
		case !anyAccount && !subset(g.SSHAccounts, accounts):
			return unprocessable("grant_mismatch", "sshAccounts exceed the request")
		case !anyAccount && !slices.ContainsFunc(g.SSHAccounts, func(a string) bool { return slices.Contains(req.SSHAccounts, a) }):
			return unprocessable("grant_mismatch", "the share names no requested account")
		case g.ExpiresAt == nil && !forever:
			return unprocessable("grant_mismatch", "a timed request needs an expiry")
		case g.ExpiresAt != nil && (!g.ExpiresAt.After(now) || (!forever && g.ExpiresAt.After(limit))):
			return unprocessable("grant_mismatch", "expiry is outside the requested duration")
		}
		return nil
	}
	refused := unprocessable("grant_missing", "the policy has no share with SSH for the requester")
	for _, g := range doc.Grants {
		if g.Grantee.Type != "user" || g.Grantee.ID != req.RequesterUserID.String() || !slices.Contains(g.Permissions, permSSH) {
			continue
		}
		if g.DeviceKey != "" {
			refused = unprocessable("grant_device_bound", "a grant for SSH cannot be bound to a device")
			continue
		}
		// An older share may stand beside the one that answers.
		if err := check(g); err != nil {
			refused = err
			continue
		}
		id, err := uuid.Parse(g.ID)
		if err != nil {
			return uuid.Nil, unprocessable("document_invalid", "grant id")
		}
		return id, nil
	}
	return uuid.Nil, refused
}

// matchDeviceGrant finds the single new grant in doc that answers a request without SSH. It must name the requester and
// the request's device key, carry exactly the requested permissions, and expire no later than the requested duration
// allows.
func matchDeviceGrant(doc policy.MachinePolicy, req pending.AccessRequest, keyID string, before []db.MachineGrant, now time.Time) (uuid.UUID, error) {
	otherDevice := false
	for _, g := range doc.Grants {
		if slices.ContainsFunc(before, func(old db.MachineGrant) bool { return old.ID.String() == g.ID }) {
			continue
		}
		if g.Grantee.Type != "user" || g.Grantee.ID != req.RequesterUserID.String() {
			continue
		}
		if g.DeviceKey != keyID {
			// The approval names a device other than the one the request carries. The approver's
			// signature covers that binding, so the approval is refused as a whole.
			otherDevice = true
			continue
		}
		if !sameSet(g.Permissions, req.Permissions) {
			return uuid.Nil, unprocessable("grant_mismatch", "permissions differ from the request")
		}
		if !subset(g.SSHAccounts, req.SSHAccounts) {
			return uuid.Nil, unprocessable("grant_mismatch", "sshAccounts exceed the request")
		}
		if req.DurationSec.Valid {
			if g.ExpiresAt == nil {
				return uuid.Nil, unprocessable("grant_mismatch", "a timed request needs an expiry")
			}
			limit := now.Add(time.Duration(req.DurationSec.Int32) * time.Second)
			if !g.ExpiresAt.After(now) || g.ExpiresAt.After(limit) {
				return uuid.Nil, unprocessable("grant_mismatch", "expiry is outside the requested duration")
			}
		}
		id, err := uuid.Parse(g.ID)
		if err != nil {
			return uuid.Nil, unprocessable("document_invalid", "grant id")
		}
		return id, nil
	}
	if otherDevice {
		return uuid.Nil, unprocessable("device_key_mismatch", "the approval binds a device key other than requesterDevice.keyId")
	}
	return uuid.Nil, unprocessable("grant_missing", "the policy adds no grant for this request")
}

func subset(a, of []string) bool {
	return !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(of, x) })
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// notifyDecided tells the requester how the request ended. decider is the approver or denier; until
// is the end of an approved grant (both are optional members of access_decided).
func (s *Server) notifyDecided(ctx context.Context, q *db.Queries, req pending.AccessRequest, status string, decider uuid.NullUUID, until pgtype.Timestamptz) error {
	data := map[string]any{"requestId": req.ID.String(), "machineId": req.MachineID.String(), "status": status, "until": nil}
	if name := notifybridge.MachineName(ctx, q, req.MachineID); name != "" {
		data["machineName"] = name
	}
	if decider.Valid {
		data["deciderUserId"] = decider.UUID.String()
	}
	if until.Valid {
		data["until"] = until.Time.UTC().Format(time.RFC3339)
	}
	return notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicAccessDecided + ":" + req.ID.String() + ":" + status,
		Topic:     notifybridge.TopicAccessDecided,
		Recipient: req.RequesterUserID.String(),
		Data:      data,
	})
}

// grantUntil returns the expiry of an approved grant, or a null timestamp when it never expires.
func grantUntil(ctx context.Context, q *db.Queries, gid uuid.UUID) (pgtype.Timestamptz, error) {
	g, err := q.GetGrant(ctx, gid)
	if err != nil {
		return pgtype.Timestamptz{}, err
	}
	return g.ExpiresAt, nil
}

// denyTokenPerIPPerMinute bounds the token-only deny calls from one source address.
const denyTokenPerIPPerMinute = 30

// denyRequest handles POST /requests/{id}/deny. It accepts either the bearer token of an approver,
// or a one-time action token from a push notification in the body (D4).
func (s *Server) denyRequest(w http.ResponseWriter, r *http.Request) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if r.Header.Get("Authorization") != "" {
		p, err := s.authenticate(r)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.decideDeny(w, r, id, &p, "", uuid.Nil)
		return
	}
	// Unauthenticated: the source rate limit comes before the small body is read (audit F6).
	if err := s.rateLimited("deny-ip:"+s.clientIP(r), denyTokenPerIPPerMinute, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		ActionToken string `json:"actionToken"`
	}
	raw, err := readRawLimit(r, maxPublicBodyBytes)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.ActionToken == "" {
		s.fail(w, unauthorized("token_missing", "Bearer token or actionToken required"))
		return
	}
	claims, err := s.parseActionToken(body.ActionToken, s.now())
	if err != nil {
		s.fail(w, unauthorized("token_invalid", "action token is invalid or expired"))
		return
	}
	rid, err := uuid.Parse(claims.RequestID)
	recipient, err2 := uuid.Parse(claims.Recipient)
	if err != nil || err2 != nil || rid != id {
		s.fail(w, unauthorized("token_invalid", "action token does not match this request"))
		return
	}
	s.decideDeny(w, r, id, nil, claims.JTI, recipient)
}

// decideDeny applies a deny. With an action token the token is consumed in the same transaction.
func (s *Server) decideDeny(w http.ResponseWriter, r *http.Request, id uuid.UUID, p *principal, jti string, recipient uuid.UUID) {
	ctx := r.Context()
	var out pending.AccessRequest
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		var actor uuid.UUID
		// signerAdmin is the administrator flag of the deciding account, read now (not from the token).
		var signerAdmin bool
		if p != nil {
			actor = p.UserID
			signerAdmin = p.Admin
		} else {
			du, err := q.GetDirectoryUser(ctx, recipient)
			if err != nil || du.Status != statusActive {
				return unauthorized("token_invalid", "recipient is not active")
			}
			actor = recipient
			// The token's recipient signs as an administrator only if the trusted set names them.
			admins, err := s.trustedAdmins(ctx, q)
			if err != nil {
				return err
			}
			signerAdmin = admins[recipient]
		}
		req, m, err := s.loadRequestForDecision(q, r, id)
		if err != nil {
			return err
		}
		// The same signer rule applies at use time: the owner, or an administrator of a lab machine. A recipient who
		// lost that role since the token was issued cannot deny with it.
		if !isOwner(m, actor) && (!signerAdmin || m.Kind != kindLab) {
			return forbidden("not_a_signer")
		}
		if req.Status != "PENDING" {
			return conflict("request_not_pending", "the request was already decided")
		}
		if !req.ExpiresAt.Time.After(s.now()) {
			return conflict("request_expired", "the request expired")
		}
		if jti != "" {
			n, err := q.ConsumeActionToken(ctx, db.ConsumeActionTokenParams{
				Jti: jti, RequestID: id, RecipientUserID: recipient, Action: "deny",
			})
			if err != nil || n == 0 {
				return unauthorized("token_used", "action token was already used or expired")
			}
		}
		// The denial opens its undo window; an undo makes the request PENDING again with its own expiresAt.
		now := s.now()
		undoUntil := now.Add(DenyUndoWindow)
		windowed, err := decidedAccessRequest(pending.DenyWithUndo(ctx, q, pending.KindAccessRequest, id, actor, now, undoUntil))
		if err != nil {
			return err
		}
		out = windowed
		if err := s.audit(ctx, q, actor, &m.ID, "request.denied", id.String(), map[string]any{"undoUntil": undoUntil.UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		return s.notifyDeniedAfterWindow(ctx, q, req, actor, undoUntil)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.requestOut(r, out))
}

// cancelRequest handles POST /requests/{id}/cancel (requester only).
func (s *Server) cancelRequest(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out pending.AccessRequest
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		req, err := getAccessRequest(ctx, q, id)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		if req.RequesterUserID != p.UserID {
			return notFound()
		}
		if req.Status != "PENDING" {
			return conflict("request_not_pending", "the request was already decided")
		}
		c, err := decidedAccessRequest(pending.Decide(ctx, q, pending.KindAccessRequest, id, pending.StatusCancelled, p.UserID, nil, s.now()))
		if err != nil {
			return err
		}
		out = c
		if err := s.audit(ctx, q, p.UserID, &req.MachineID, "request.cancelled", id.String(), nil); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.requestOut(r, out))
}

// notifyDeniedAfterWindow queues the requester's denial notification for the end of the undo window. It is in the
// outbox with next_attempt_at set, so it is not sent before then and an undo removes it (PROTOCOL.md 12.1a).
func (s *Server) notifyDeniedAfterWindow(ctx context.Context, q *db.Queries, req pending.AccessRequest, decider uuid.UUID, undoUntil time.Time) error {
	ev := deniedEvent(ctx, q, req, uuid.NullUUID{UUID: decider, Valid: true}, pgtype.Timestamptz{})
	return notifybridge.EnqueueAt(ctx, q, ev, undoUntil)
}

// deniedEvent builds the access_decided notification of a denial. It shares its ID with the delayed send.
func deniedEvent(ctx context.Context, q *db.Queries, req pending.AccessRequest, decider uuid.NullUUID, until pgtype.Timestamptz) notifybridge.Event {
	data := map[string]any{"requestId": req.ID.String(), "machineId": req.MachineID.String(), "status": "DENIED", "until": nil}
	if name := notifybridge.MachineName(ctx, q, req.MachineID); name != "" {
		data["machineName"] = name
	}
	if decider.Valid {
		data["deciderUserId"] = decider.UUID.String()
	}
	if until.Valid {
		data["until"] = until.Time.UTC().Format(time.RFC3339)
	}
	return notifybridge.Event{
		ID:        deniedNotifyID(req.ID),
		Topic:     notifybridge.TopicAccessDecided,
		Recipient: req.RequesterUserID.String(),
		Data:      data,
	}
}

// undoDeny handles POST /requests/{id}/undo-deny. Only the user who denied the request may undo it, and only inside
// the undo window. The request is PENDING again with its original expiresAt, and the requester's notification is
// removed from the outbox. A second undo by the same user returns the same PENDING state.
func (s *Server) undoDeny(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out pending.AccessRequest
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		req, err := getAccessRequest(ctx, q, id)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		if req.UndoneAt.Valid {
			// Idempotent for the decider: the state the first undo left behind.
			if req.UndoneByID.Valid && req.UndoneByID.UUID == p.UserID {
				out = req
				return nil
			}
			return conflict("request_not_denied", "the denial was already undone")
		}
		if req.Status != "DENIED" {
			return conflict("request_not_denied", "the request is not denied")
		}
		if !req.DecidedByID.Valid || req.DecidedByID.UUID != p.UserID {
			return forbidden("not_the_decider")
		}
		now := s.now()
		if !req.UndoUntil.Valid || !req.UndoUntil.Time.After(now) || req.FinalAt.Valid {
			return conflict("undo_expired", "the undo window has ended")
		}
		if !req.ExpiresAt.Time.After(now) {
			return conflict("request_expired", "the request expired; it cannot be restored")
		}
		restoredRow, err := pending.UndoDenial(ctx, q, pending.KindAccessRequest, id, p.UserID, now)
		if errors.Is(err, pending.ErrNotPending) {
			return conflict("undo_expired", "the undo window has ended")
		}
		restored, err := decidedAccessRequest(restoredRow, err)
		if err != nil {
			return err
		}
		if _, err := q.DeleteUnsentBridgeOutbox(ctx, deniedNotifyID(id)); err != nil {
			return internalErr(err)
		}
		out = restored
		return s.audit(ctx, q, p.UserID, &req.MachineID, "request.deny_undone", id.String(), map[string]any{"restoredExpiresAt": restored.ExpiresAt.Time.UTC().Format(time.RFC3339)})
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.requestOut(r, out))
}

// FinalizeDenials records the final decision of each denial whose undo window has ended without an undo. It is
// idempotent: decision_final_at is set once. It returns how many denials it finalized.
func (s *Server) FinalizeDenials(ctx context.Context) (int, error) {
	n := 0
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		rows, err := pending.FinalizeDenials(ctx, q, s.now())
		if err != nil {
			return internalErr(err)
		}
		n = len(rows)
		for _, row := range rows {
			actor := uuid.Nil
			if row.DecidedByID.Valid {
				actor = row.DecidedByID.UUID
			}
			machine := row.MachineID.UUID
			if err := s.audit(ctx, q, actor, &machine, "request.decision_final", row.ID.String(), map[string]any{"decision": "DENIED"}); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// RunDenialFinalizer finalizes denials until ctx ends. A failed pass is logged and retried on the next tick.
func (s *Server) RunDenialFinalizer(ctx context.Context) {
	t := time.NewTicker(DenialFinalizeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.FinalizeDenials(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("denial finalize failed", "cause", fmt.Sprintf("%T", err))
			}
		}
	}
}
