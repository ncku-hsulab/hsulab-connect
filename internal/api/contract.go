package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// recentVerification is how old the token's auth_time may be for a chain reset (PROTOCOL.md 12.1a).
const recentVerification = 5 * time.Minute

// relayHealthyWithin is how recent the relay's last presence batch must be for relayHealthy.
const relayHealthyWithin = 60 * time.Second

// personName is the display name of a directory user, or the username.
func personName(u db.DirectoryUser) string {
	if u.Name.Valid && u.Name.String != "" {
		return u.Name.String
	}
	return u.Username
}

// userName returns the display name of a user id, or "" when the user is not in the mirror.
func (s *Server) userName(ctx context.Context, q *db.Queries, id uuid.UUID) string {
	du, err := q.GetDirectoryUser(ctx, id)
	if err != nil {
		return ""
	}
	return personName(du)
}

// userUsername is a person's Portal username from the mirrored directory, or "" when unknown. The SSH page
// offers it as the default local account (the same-name account).
func (s *Server) userUsername(ctx context.Context, q *db.Queries, id uuid.UUID) string {
	du, err := q.GetDirectoryUser(ctx, id)
	if err != nil {
		return ""
	}
	return du.Username
}

// relayHealthy reports whether the relay sent a presence batch recently.
func (s *Server) relayHealthy(ctx context.Context, q *db.Queries) (bool, error) {
	seen, err := q.GetRelayHeartbeat(ctx)
	if err != nil {
		if noRows(err) {
			return false, nil
		}
		return false, internalErr(err)
	}
	return seen.Valid && s.now().Sub(seen.Time) < relayHealthyWithin, nil
}

// decodePolicy decodes the stored machine policy document, or reports that there is none.
func decodePolicy(envelope []byte) (policy.MachinePolicy, bool) {
	if len(envelope) == 0 {
		return policy.MachinePolicy{}, false
	}
	env, err := policy.DecodeEnvelope(envelope)
	if err != nil {
		return policy.MachinePolicy{}, false
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.MachinePolicy{}, false
	}
	doc, err := policy.MachinePolicyOf(raw)
	if err != nil {
		return policy.MachinePolicy{}, false
	}
	return doc, true
}

// machineExtras adds the MachineDetail fields of PROTOCOL.md 12.1a to a full view: the policy summary,
// the machine keys, relay health, network rates, the applied version and the caller's grant ID.
func (s *Server) machineExtras(ctx context.Context, a access, out map[string]any) error {
	q := s.st.Queries()
	m := a.machine
	out["machineKey"] = policy.EncodeBase64URL(m.PublicKey)
	out["machineKeyId"] = policy.KeyIDFor(m.PublicKey)
	out["noiseKey"] = nil
	if len(m.NoiseKey) == 32 {
		out["noiseKey"] = policy.EncodeBase64URL(m.NoiseKey)
	}
	out["autoUpdate"] = m.AutoUpdate
	out["latestVersion"] = nilIfEmpty(s.cfg.LatestDaemonVersion)
	out["appliedPolicyVersion"] = nil
	if m.AppliedPolicyVersion.Valid {
		out["appliedPolicyVersion"] = m.AppliedPolicyVersion.Int64
	}
	healthy, err := s.relayHealthy(ctx, q)
	if err != nil {
		return err
	}
	out["relayHealthy"] = healthy
	out["networkRxBytesPerSec"] = nil
	out["networkTxBytesPerSec"] = nil
	if s.metrics != nil {
		if samples, err := s.metrics.Samples(ctx, m.ID, s.now().Add(-time.Minute)); err == nil && len(samples) > 0 {
			last := samples[len(samples)-1]
			out["networkRxBytesPerSec"] = last["networkRxBytesPerSec"]
			out["networkTxBytesPerSec"] = last["networkTxBytesPerSec"]
		}
	}
	out["grantId"] = s.callerGrantID(a)
	if doc, ok := decodePolicy(m.PolicyEnvelope); ok {
		signers := make([]map[string]any, 0, len(doc.Signers))
		for _, sg := range doc.Signers {
			name, username := "", ""
			if uid, err := uuid.Parse(sg.UserID); err == nil {
				name, username = s.userName(ctx, q, uid), s.userUsername(ctx, q, uid)
			}
			signers = append(signers, map[string]any{"userId": sg.UserID, "name": name, "username": username, "chainRootKeyId": sg.RootKeyID})
		}
		out["policy"] = map[string]any{
			"ssh": map[string]any{
				"enabled": doc.SSH.Enabled, "portalCert": doc.SSH.PortalCert, "accountMap": doc.SSH.AccountMap,
				"sharedServer": map[string]any{"enabled": doc.SSH.SharedServer.Enabled, "groups": doc.SSH.SharedServer.Groups},
			},
			"adminsAllowed": map[string]any{"tunnel": doc.AdminsAllowed.Tunnel, "sshAccounts": doc.AdminsAllowed.SSHAccounts},
			"ownerAnyPort":  doc.OwnerAnyPort,
			"signers":       signers,
		}
	} else {
		out["policy"] = nil
	}
	return nil
}

// callerGrantID is the caller's applicable grant: "owner", the caller's active grant, or "admin".
func (s *Server) callerGrantID(a access) any {
	if a.owner {
		return "owner"
	}
	if a.labAdmin() {
		return "admin"
	}
	now := s.now()
	// Prefer an active grant that carries SSH: the SSH tunnel names this grant, and a VIEW-only grant
	// (for example a share used to see a personal machine) cannot open it.
	for _, g := range a.grants {
		if granteeMatches(a.caller, g) && grantActive(g, now) && slices.Contains(g.Permissions, permSSH) {
			return g.ID.String()
		}
	}
	for _, g := range a.grants {
		if granteeMatches(a.caller, g) && grantActive(g, now) {
			return g.ID.String()
		}
	}
	if a.admin {
		return "admin"
	}
	return nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// patchMachineSettings handles PATCH /machines/{id}/settings. autoUpdate is stored and delivered to the
// daemon as a machine_settings feed item.
func (s *Server) patchMachineSettings(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	var body struct {
		AutoUpdate *bool `json:"autoUpdate"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.AutoUpdate == nil {
		s.fail(w, unprocessable("settings", "autoUpdate is required"))
		return
	}
	v := *body.AutoUpdate
	err = s.st.InTx(r.Context(), func(q *db.Queries) error {
		if _, err := q.SetMachineAutoUpdate(r.Context(), db.SetMachineAutoUpdateParams{ID: id, AutoUpdate: v}); err != nil {
			return internalErr(err)
		}
		if _, err := store.AppendFeed(r.Context(), q, "machine_settings", &id, map[string]any{"autoUpdate": v}); err != nil {
			return internalErr(err)
		}
		return s.audit(r.Context(), q, p.UserID, &id, "machine.settings", a.machine.Name, map[string]any{"autoUpdate": v})
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"autoUpdate": v})
}

// listMachineAccounts handles GET /machines/{id}/accounts: the account ledger the daemon reported.
func (s *Server) listMachineAccounts(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListActiveLocalAccountsForMachine(ctx, id)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, acc := range rows {
		var home any
		if acc.HomeBytes.Valid {
			home = acc.HomeBytes.Int64
		}
		items = append(items, map[string]any{
			"username":         acc.Username,
			"createdFor":       s.userName(ctx, q, acc.ForUserID),
			"createdForUserId": acc.ForUserID.String(),
			"createdAt":        acc.CreatedAt.Time,
			"homeBytes":        home,
			"groups":           stringsOrEmpty(acc.Groups),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// activityCursor encodes the position after the last session of a page.
func activityCursor(at time.Time, id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + "|" + id.String()))
}

func parseActivityCursor(raw string) (time.Time, uuid.UUID, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, uuid.Nil, err
	}
	at, id, ok := strings.Cut(string(b), "|")
	if !ok {
		return time.Time{}, uuid.Nil, errors.New("cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, uuid.Nil, err
	}
	u, err := uuid.Parse(id)
	return t, u, err
}

// listMachineActivity handles GET /machines/{id}/activity: sessions reported by the relay, newest first.
func (s *Server) listMachineActivity(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	const pageSize = 50
	arg := db.ListMachineSessionsParams{MachineID: id, MaxRows: pageSize + 1}
	// ?kind=SSH|FORWARD|ROUTE filters on the server, so each kind pages on its own.
	switch kind := r.URL.Query().Get("kind"); kind {
	case "":
	case "SSH", "FORWARD", "ROUTE":
		arg.Kind = kind
	default:
		s.fail(w, badRequest("kind", "unknown kind"))
		return
	}
	if raw := r.URL.Query().Get("before"); raw != "" {
		at, sid, err := parseActivityCursor(raw)
		if err != nil {
			s.fail(w, badRequest("before", "invalid cursor"))
			return
		}
		arg.HasCursor = true
		arg.CursorStartedAt = pgtype.Timestamptz{Time: at, Valid: true}
		arg.CursorID = sid
	}
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListMachineSessions(ctx, arg)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	next := any(nil)
	if len(rows) > pageSize {
		rows = rows[:pageSize]
		last := rows[len(rows)-1]
		next = activityCursor(last.StartedAt.Time, last.ID)
	}
	items := make([]map[string]any, 0, len(rows))
	for _, sess := range rows {
		person := ""
		if sess.UserID.Valid {
			person = s.userName(ctx, q, sess.UserID.UUID)
		}
		var dur any
		if sess.EndedAt.Valid {
			dur = int64(sess.EndedAt.Time.Sub(sess.StartedAt.Time).Seconds())
		}
		// deviceLabel is the label of the device key the session used (null when the key is gone).
		var deviceLabel any
		if sess.DeviceKeyID.Valid {
			if id, err := uuid.Parse(sess.DeviceKeyID.String); err == nil {
				if key, err := q.GetDeviceKey(ctx, id); err == nil {
					deviceLabel = key.Label
				}
			}
		}
		items = append(items, map[string]any{
			"id": sess.ID.String(), "at": sess.StartedAt.Time, "kind": sess.Kind, "person": person,
			"service": textOrNil(sess.Service), "device": textOrNil(sess.DeviceKeyID), "deviceLabel": deviceLabel,
			"grantId": textOrNil(sess.GrantID), "durationSec": dur, "bytesIn": sess.BytesIn, "bytesOut": sess.BytesOut,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": next})
}

// policyHistory handles GET /machines/{id}/policy/history: every accepted signed version, newest first.
func (s *Server) policyHistory(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	var before int64
	if raw := r.URL.Query().Get("before"); raw != "" {
		if _, err := fmt.Sscanf(raw, "%d", &before); err != nil || before < 0 {
			s.fail(w, badRequest("before", "before must be a version number"))
			return
		}
	}
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListPolicyVersions(ctx, db.ListPolicyVersionsParams{MachineID: id, Before: before, MaxRows: 50})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, v := range rows {
		signerName := s.userName(ctx, q, v.UploadedByUserID)
		device := s.keyLabel(ctx, q, v.UploadedByUserID, v.SignerKeyID)
		summary := ""
		if env, err := policy.DecodeEnvelope(v.Envelope); err == nil {
			if doc, ok := decodePolicy(v.Envelope); ok {
				_ = env
				summary = fmt.Sprintf("services %d, grants %d, ssh %s", len(doc.Services), len(doc.Grants), onOff(doc.SSH.Enabled))
			}
		}
		// A version signed by the machine key is a local reset-lock version (I4 follow-ups).
		source := "signed"
		if v.SignerKeyID == policy.KeyIDFor(a.machine.PublicKey) {
			source = "local_reset"
		}
		items = append(items, map[string]any{
			"version": v.Version, "signedAt": v.IssuedAt.Time, "signerName": signerName,
			"signerDevice": device, "summary": summary, "headHash": v.HeadHash, "source": source,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// keyLabel returns the label of the user's chain key with the given key ID, or "".
func (s *Server) keyLabel(ctx context.Context, q *db.Queries, user uuid.UUID, keyID string) string {
	rows, err := q.ListDeviceKeysForUser(ctx, user)
	if err != nil {
		return ""
	}
	for _, k := range rows {
		if policy.KeyIDFor(k.PublicKey) == keyID {
			return k.Label
		}
	}
	return ""
}

// recordPolicyVersion stores an accepted signed version in the machine's history (簽署紀錄).
func (s *Server) recordPolicyVersion(ctx context.Context, q *db.Queries, actor, machineID uuid.UUID, version uint64, headHash, signedBy string, canonical []byte, issuedAt time.Time) error {
	if err := q.InsertPolicyVersion(ctx, db.InsertPolicyVersionParams{
		MachineID: machineID, Version: int64(version), HeadHash: headHash, SignerKeyID: signedBy, //nolint:gosec // versions are small counters
		UploadedByUserID: actor, Envelope: canonical, IssuedAt: pgtype.Timestamptz{Time: issuedAt.UTC(), Valid: true},
	}); err != nil {
		return internalErr(err)
	}
	return nil
}

// cancelCommand handles POST /machines/{id}/commands/{cid}/cancel. A command can be canceled only while
// it is still queued: once an online machine has been sent it, the command cannot be recalled.
func (s *Server) cancelCommand(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	cid := r.PathValue("cid")
	if _, err := uuid.Parse(cid); err != nil {
		s.fail(w, badRequest("cid", "command id must be a UUID"))
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	if !strings.Contains(string(a.machine.PendingCommand), cid) {
		s.fail(w, conflict("command_not_pending", "that command is not queued"))
		return
	}
	if a.machine.Online {
		s.fail(w, conflict("command_in_flight", "the machine is online and the command was already sent"))
		return
	}
	err = s.st.InTx(r.Context(), func(q *db.Queries) error {
		n, err := q.ClearPendingCommand(r.Context(), db.ClearPendingCommandParams{ID: id, CommandID: cid})
		if err != nil {
			return internalErr(err)
		}
		if n == 0 {
			return conflict("command_not_pending", "that command is not queued")
		}
		if _, err := store.AppendFeed(r.Context(), q, "command", &id, map[string]any{"commandId": cid, "canceled": true}); err != nil {
			return internalErr(err)
		}
		return s.audit(r.Context(), q, p.UserID, &id, "machine.command_canceled", cid, nil)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": cid, "canceled": true})
}

// searchPeople handles GET /people?q=: ACTIVE users whose username or name matches, at most 20.
func (s *Server) searchPeople(w http.ResponseWriter, r *http.Request, p principal) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query == "" || len(query) > 64 {
		s.fail(w, badRequest("q", "q must be 1 to 64 characters"))
		return
	}
	if err := s.rateLimited("people:"+p.UserID.String(), 30, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	users, err := q.SearchActiveDirectoryUsers(ctx, db.SearchActiveDirectoryUsersParams{
		Pattern: "%" + likeEscape(query) + "%", MaxRows: 20,
	})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(users))
	for _, u := range users {
		root := any(nil)
		if rows, err := q.ListDeviceKeysForUser(ctx, u.ID); err == nil {
			if rootID, ok := chainRootKeyID(rows); ok {
				root = rootID
			}
		}
		var avatar any
		if u.Picture.Valid {
			avatar = u.Picture.String
		}
		items = append(items, map[string]any{
			"id": u.ID.String(), "username": u.Username, "name": personName(u), "avatar": avatar, "chainRootKeyId": root,
		})
	}
	out := map[string]any{"items": items}
	// include=roles also searches directory roles by name (share pickers: a role grant, or a role as a signer).
	if strings.Contains(r.URL.Query().Get("include"), "roles") {
		roles, err := s.roleHits(ctx, q, query)
		if err != nil {
			s.fail(w, err)
			return
		}
		out["roles"] = roles
	}
	writeJSON(w, http.StatusOK, out)
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// postAccountRemoval handles POST /machines/{id}/account-removals. The body is a signed
// hsulab.account-removal/1 envelope, verified against the machine's current signers. The removal is stored
// and queued for up to 24 h (MaxAccountRemovalAge from issuedAt) until the daemon reports a result. The
// relay forwards it when the machine is online and again on every Welcome until then. The daemon verifies
// it again before it removes anything, and keeps removalId single use.
func (s *Server) postAccountRemoval(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	grants, err := q.ListGrantsForMachine(ctx, id)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	state, _, err := s.currentState(ctx, q, a.machine, grants)
	if err != nil {
		s.fail(w, err)
		return
	}
	sessions, err := s.checkSessionSignatures(ctx, q, p, env)
	if err != nil {
		s.fail(w, err)
		return
	}
	doc, err := policy.AcceptAccountRemoval(env, state, s.policyVerifier(), s.now())
	if err != nil {
		s.fail(w, rejectPolicy(err))
		return
	}
	removalID, err := uuid.Parse(doc.RemovalID)
	if err != nil {
		s.fail(w, unprocessable("account_removal_invalid", "removalId"))
		return
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", "payload is not base64url"))
		return
	}
	sum := sha256.Sum256(payload)
	docHash := hex.EncodeToString(sum[:])
	envRaw, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	expires := doc.IssuedAt.Add(policy.MaxAccountRemovalAge)
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.InsertAccountRemovalDocument(ctx, db.InsertAccountRemovalDocumentParams{
			DocumentHash: docHash, MachineID: id, UploadedByUserID: p.UserID, RemovalID: removalID,
			ExpiresAt: pgtype.Timestamptz{Time: expires, Valid: true},
		})
		if err != nil {
			return internalErr(err)
		}
		if n == 0 {
			return conflict("removal_replayed", "this removal document was already accepted")
		}
		if _, err := store.AppendFeed(ctx, q, "account_removal", &id, map[string]any{
			"removalId": removalID.String(), "envelope": json.RawMessage(envRaw), "expiresAt": expires.UTC().Format(time.RFC3339),
		}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &id, "machine.account_removal", docHash, nil); err != nil {
			return err
		}
		if err := s.recordSessionSigned(ctx, q, p, sessions, &id, false); err != nil {
			return err
		}
		return s.recordAutomationSigned(ctx, q, env, &id)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"documentHash": docHash, "removalId": removalID.String(), "status": "queued",
		"queuedAt": s.now().UTC().Format(time.RFC3339), "expiresAt": expires.UTC().Format(time.RFC3339),
		"online": a.machine.Online,
	})
}

// getAccountRemoval handles GET /machines/{id}/account-removals/{removalId}: the status of one removal.
// A removal still queued past its expiry reads as expired. Owners and administrators only.
func (s *Server) getAccountRemoval(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	removalID, err := uuid.Parse(r.PathValue("removalId"))
	if err != nil {
		s.fail(w, notFound())
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	row, err := s.st.Queries().GetAccountRemoval(r.Context(), db.GetAccountRemovalParams{MachineID: id, RemovalID: removalID})
	if noRows(err) {
		s.fail(w, notFound())
		return
	}
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	status := row.Status
	if status == "queued" && !s.now().Before(row.ExpiresAt.Time) {
		status = "expired"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"removalId": removalID.String(), "documentHash": row.DocumentHash, "status": status,
		"errorCode": textOrNil(row.ResultCode),
		"queuedAt":  row.CreatedAt.Time.UTC().Format(time.RFC3339), "expiresAt": row.ExpiresAt.Time.UTC().Format(time.RFC3339),
		"resultAt": timeOrNil(row.ResultAt),
	})
}

// putMount handles PUT /me/mounts/{machineId}/{service}. It is the caller's own preference: it changes
// the AccessView entries of that person on all their devices.
func (s *Server) putMount(w http.ResponseWriter, r *http.Request, p principal) {
	machineID, err := uuid.Parse(r.PathValue("machineId"))
	if err != nil {
		s.fail(w, badRequest("machineId", "machineId must be a UUID"))
		return
	}
	service := r.PathValue("service")
	if !reductionServicePattern.MatchString(service) {
		s.fail(w, badRequest("service", "service must be a service name"))
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.Enabled == nil {
		s.fail(w, unprocessable("enabled", "enabled is required"))
		return
	}
	a, err := s.loadAccess(r.Context(), p, machineID, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.owner && !a.admin && !a.hasPerm(permFORWARD) && !a.hasPerm(permVIEW) {
		s.fail(w, notFound())
		return
	}
	ctx := r.Context()
	services, err := s.st.Queries().ListMachineServices(ctx, machineID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	known := false
	for _, sv := range services {
		if sv.Name == service {
			known = true
		}
	}
	if !known {
		s.fail(w, notFound())
		return
	}
	enabled := *body.Enabled
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.UpsertServiceMount(ctx, db.UpsertServiceMountParams{
			UserID: p.UserID, MachineID: machineID, Service: service, Enabled: enabled,
		}); err != nil {
			return internalErr(err)
		}
		return accessview.Recompute(ctx, q, []uuid.UUID{p.UserID})
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"machineId": machineID.String(), "service": service, "enabled": enabled})
}

// deviceKeyGrants handles GET /device-keys/{id}/grants: active grants bound to the caller's device key,
// or introduced into policy by it (removal cascade, rev. 3).
func (s *Server) deviceKeyGrants(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	key, err := q.GetDeviceKey(ctx, id)
	if err != nil || key.UserID != p.UserID {
		s.fail(w, notFound())
		return
	}
	keyID := policy.KeyIDFor(key.PublicKey)
	rows, err := q.ListActiveGrantsBoundOrSignedByKey(ctx, db.ListActiveGrantsBoundOrSignedByKeyParams{
		DeviceKeyID: uuid.NullUUID{UUID: id, Valid: true}, KeyID: pgtype.Text{String: keyID, Valid: true},
	})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, g := range rows {
		m, err := q.GetMachine(ctx, g.MachineID)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		relation := "signed"
		if g.DeviceKeyID.Valid && g.DeviceKeyID.UUID == id {
			relation = "bound"
		}
		granteeName := ""
		if g.GranteeUserID.Valid {
			granteeName = s.userName(ctx, q, g.GranteeUserID.UUID)
		}
		items = append(items, map[string]any{
			"grantId": g.ID.String(), "machineId": m.ID.String(), "machineName": m.Name, "granteeName": granteeName,
			"permissions": stringsOrEmpty(g.Permissions), "sshAccounts": stringsOrEmpty(g.SshAccounts),
			"expiresAt": timeOrNil(g.ExpiresAt), "relation": relation,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// passkeyLinkDraft handles POST /device-keys/link-draft. It returns the unsigned device-link document that
// adds a passkey to the caller's live chain. The client signs it with a chain key.
func (s *Server) passkeyLinkDraft(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Kind         string `json:"kind"`
		Label        string `json:"label"`
		PublicKey    string `json:"publicKey"`
		CredentialID string `json:"credentialId"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.Kind != "PASSKEY" {
		s.fail(w, unprocessable("device_key_kind", "kind must be PASSKEY"))
		return
	}
	if len(body.Label) < 1 || len(body.Label) > 80 {
		s.fail(w, unprocessable("device_key_label", "label must be 1..80 characters"))
		return
	}
	cose, err := policy.DecodeBase64URL(body.PublicKey)
	if err != nil || len(cose) == 0 {
		s.fail(w, unprocessable("key_invalid", "publicKey must be the passkey COSE key"))
		return
	}
	if _, err := policy.DecodeBase64URL(body.CredentialID); err != nil {
		s.fail(w, unprocessable("credential_id", "credentialId must be base64url"))
		return
	}
	ctx := r.Context()
	rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	if len(rows) == 0 {
		s.fail(w, unprocessable("no_signer_chain", "the caller has no chain root"))
		return
	}
	last := rows[len(rows)-1]
	lastEnv, err := policy.DecodeEnvelope(last.LinkEnvelope)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	lastPayload, err := policy.DecodeBase64URL(lastEnv.Payload)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: p.UserID.String(), ChainSeq: uint64(len(rows)),
		PrevHash: headHash(lastPayload),
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(cose), Type: policy.KeyTypeWebAuthn, PublicKey: body.PublicKey, Label: body.Label},
		Label:    body.Label,
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"payload": policy.EncodeBase64URL(payload), "challenge": policy.HashBase64URL(payload),
		"chainSeq": link.ChainSeq, "prevHash": link.PrevHash,
	})
}

// resetChain handles POST /device-keys/reset. The caller lost the chain. It needs a recent sign-in
// (auth_time within 5 minutes; absent is refused with recent_verification_required), revokes every key of
// the live chain, MACHINE links included, with its bound and introduced grants, and starts a new generation with the new self-signed root in the body.
//
// The new root is either a self-signed CLI root link (`root`, which needs auth_time within 5 minutes), or a chain-root
// document signed by one of the caller's registered passkeys (`chainRoot`, signing UX 2026-12-03). The passkey's
// assertion is itself the recent check: its issuedAt must be within 5 minutes, as for a first passkey root, so the
// dashboard does not ask for a separate re-verification before the one Passkey prompt.
func (s *Server) resetChain(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Root      json.RawMessage `json:"root"`
		ChainRoot json.RawMessage `json:"chainRoot"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	newRoot, err := s.resetRoot(p, body.Root, body.ChainRoot)
	if err != nil {
		s.fail(w, err)
		return
	}
	pub, canonical := newRoot.publicKey, newRoot.envelope
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		// MACHINE links of the old generation are revoked with the chain (T-B2 follow-ups). Their machines
		// re-pin with sudo hsulab machine reset-lock, which creates a new MACHINE link under the new chain.
		// A key that was ever revoked is refused by every daemon (the global feed keys revocations by key ID), so
		// it can never root a chain again. A live key of this chain may: it is carried into the new generation.
		if err := refuseRevokedKey(ctx, q, p.UserID, pub, "root_key_revoked"); err != nil {
			return err
		}
		rows, _, err := devicechain.RevokeChain(ctx, q, p.UserID, p.UserID, revokeOptions{
			Lost: true, AlsoRevokeGrants: true, Carry: policy.KeyIDFor(pub),
		})
		if err != nil {
			return internalErr(err)
		}
		// The root the reset replaces: the chainSeq 0 entry of the newest generation (nil on a first chain).
		var previousRoot *db.UserDeviceKey
		for i := range rows {
			if rows[i].ChainSeq == 0 && (previousRoot == nil || rows[i].ChainGeneration > previousRoot.ChainGeneration) {
				previousRoot = &rows[i]
			}
		}
		gen, err := q.NewestChainGeneration(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		root, err := q.InsertDeviceKeyInGeneration(ctx, db.InsertDeviceKeyInGenerationParams{
			UserID: p.UserID, Kind: newRoot.kind, PublicKey: pub, CredentialID: newRoot.credentialID, Label: newRoot.label,
			SignedByID: uuid.NullUUID{}, Signature: nil, ChainSeq: 0, LinkEnvelope: canonical, ChainGeneration: gen + 1,
		})
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("device_key_duplicate", "this key is already in a live chain")
			}
			return internalErr(err)
		}
		// A CLI root is trusted on first use (method first_use); a passkey root is a registered passkey that signed its
		// own root (method passkey). The reset notice goes first.
		if err := s.recordChainReset(ctx, q, p.UserID, root, previousRoot); err != nil {
			return err
		}
		if err := s.recordChainCreated(ctx, q, p.UserID, root, newRoot.method, newRoot.label); err != nil {
			return err
		}
		if _, err := store.AppendFeed(ctx, q, "user_chain", nil, map[string]any{
			"userId": p.UserID.String(), "deviceKeyId": root.ID.String(), "keyId": policy.KeyIDFor(pub), "revoked": false,
		}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "device_chain.reset", root.ID.String(), nil); err != nil {
			return err
		}
		if err := s.recordAutomationSignedRaw(ctx, q, canonical, nil); err != nil {
			return err
		}
		out = deviceKeyJSON(root)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// resetRootKey is the root of the generation a reset starts.
type resetRootKey struct {
	kind, label, method string
	publicKey           []byte
	credentialID        []byte
	envelope            []byte
}

// resetRoot checks the new root of a reset: exactly one of a CLI root link (with auth_time within 5 minutes) or a
// passkey-signed chain root (issuedAt within 5 minutes, the passkey registered to the caller).
func (s *Server) resetRoot(p principal, cliRoot, chainRoot json.RawMessage) (resetRootKey, error) {
	if present(cliRoot) == present(chainRoot) {
		return resetRootKey{}, unprocessable("root_invalid", "send exactly one of root and chainRoot")
	}
	if present(chainRoot) {
		env, err := policy.DecodeEnvelope(chainRoot)
		if err != nil {
			return resetRootKey{}, unprocessable("document_invalid", err.Error())
		}
		doc, _, err := policy.NewDeviceChain(p.UserID.String()).AcceptRoot(env, s.policyVerifier())
		if err != nil {
			return resetRootKey{}, rejectPolicy(err)
		}
		key, cid, err := policy.PasskeyRootKey(doc)
		if err != nil {
			return resetRootKey{}, rejectPolicy(err)
		}
		if err := requirePasskeyRegistered(p, key.Public); err != nil {
			return resetRootKey{}, err
		}
		issued := doc.IssuedAt.Time
		if s.now().Sub(issued) > recentVerification || issued.After(s.now().Add(5*time.Minute)) {
			return resetRootKey{}, &problemError{
				status: http.StatusForbidden, code: "recent_verification_required",
				title: "Sign the chain root again: its issuedAt is not recent",
			}
		}
		canonical, err := env.Canonical()
		if err != nil {
			return resetRootKey{}, internalErr(err)
		}
		return resetRootKey{
			kind: "PASSKEY", label: passkeyRootLabel, method: "passkey",
			publicKey: key.Public, credentialID: cid, envelope: canonical,
		}, nil
	}
	if p.AuthTime.IsZero() || s.now().Sub(p.AuthTime) > recentVerification || p.AuthTime.After(s.now().Add(5*time.Minute)) {
		return resetRootKey{}, &problemError{status: http.StatusForbidden, code: "recent_verification_required", title: "Sign in again to reset the chain"}
	}
	env, err := policy.DecodeEnvelope(cliRoot)
	if err != nil {
		return resetRootKey{}, unprocessable("document_invalid", err.Error())
	}
	link, _, err := policy.NewDeviceChain(p.UserID.String()).AcceptLink(env, s.policyVerifier())
	if err != nil {
		return resetRootKey{}, rejectPolicy(err)
	}
	if link.ChainSeq != 0 || link.Kind == policy.KindMachine {
		return resetRootKey{}, unprocessable("root_invalid", "a reset needs a CLI root link")
	}
	pub, err := policy.DecodeBase64URL(link.NewKey.PublicKey)
	if err != nil || len(pub) != 32 {
		return resetRootKey{}, unprocessable("device_key_kind_unsupported", "the root key must be Ed25519")
	}
	canonical, err := env.Canonical()
	if err != nil {
		return resetRootKey{}, internalErr(err)
	}
	return resetRootKey{kind: "CLI", label: link.Label, method: "first_use", publicKey: pub, envelope: canonical}, nil
}

// Compile-time guard that the accessview package stays in use by this file.
var _ = accessview.Recompute
