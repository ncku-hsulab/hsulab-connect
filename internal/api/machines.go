package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// listedPermissions are the permissions a machine view shows the caller (the "permissions" field). Decisions never
// read this list; they use a.perms and adminLogin. A current administrator on a machine that offers admin logins (a
// lab machine, or a personal machine whose owner signed it) is shown SSH, because clients that gate SSH on this list
// (CLI v0.1.23) would otherwise refuse them (PROTOCOL.md 12.7, 12.28).
//
// adminLogins is whether the current version lets administrators log in (adminLogin, read from the policy).
func listedPermissions(a access, adminLogins bool) []string {
	out := append([]string{}, a.perms...)
	if a.admin && adminLogins && !slices.Contains(out, permSSH) {
		out = append(out, permSSH)
	}
	return out
}

// offersAdminLogins is whether a version lets administrators log in: SSH on and admin accounts listed. The machine
// list reads the same from the stored payload in SQL (ListMachineSummaries.admin_logins).
func offersAdminLogins(doc policy.MachinePolicy) bool {
	return doc.SSH.Enabled && len(doc.AdminsAllowed.SSHAccounts) > 0
}

// policyAdminLogins is offersAdminLogins of a stored envelope.
func policyAdminLogins(envelope []byte) bool {
	doc, ok := decodePolicy(envelope)
	return ok && offersAdminLogins(doc)
}

// machineJSON is the wire shape of a Machine (openapi Machine). Limited views fill only the
// fields a lab member may see: name, kind and the request action (D3).
func machineJSON(a access, adminLogins bool) map[string]any {
	m := a.machine
	out := map[string]any{
		"id":            m.ID.String(),
		"name":          m.Name,
		"kind":          m.Kind,
		"mine":          a.owner,
		"permissions":   listedPermissions(a, adminLogins),
		"online":        false,
		"policyVersion": m.PolicyVersion,
		"disabled":      m.DisabledAt.Valid,
		"ownerUserId":   nil,
	}
	if !a.full {
		out["policyVersion"] = 0
		out["disabled"] = false
		delete(out, "ownerUserId")
		return out
	}
	out["ownerUserId"] = m.OwnerUserID.String()
	out["online"] = m.Online
	out["hostname"] = textOrNil(m.Hostname)
	out["os"] = textOrNil(m.Os)
	out["arch"] = textOrNil(m.Arch)
	out["daemonVersion"] = textOrNil(m.DaemonVersion)
	out["lastOnlineAt"] = timeOrNil(m.LastOnlineAt)
	out["transport"] = textOrNil(m.Transport)
	return out
}

// grantJSON is the wire shape of a Grant.
func grantJSON(g db.MachineGrant) map[string]any {
	grantee := map[string]any{"type": "user", "id": g.GranteeUserID.UUID.String()}
	if g.GranteeRoleID.Valid {
		grantee = map[string]any{"type": "role", "id": g.GranteeRoleID.UUID.String()}
	}
	out := map[string]any{
		"id":            g.ID.String(),
		"grantee":       grantee,
		"permissions":   g.Permissions,
		"sshAccounts":   stringsOrEmpty(g.SshAccounts),
		"policyVersion": g.PolicyVersion,
		"createdAt":     g.CreatedAt.Time,
		"deviceKeyId":   nil,
		"expiresAt":     timeOrNil(g.ExpiresAt),
		"requestId":     nil,
		"revokedAt":     timeOrNil(g.RevokedAt),
	}
	if g.DeviceKeyID.Valid {
		out["deviceKeyId"] = g.DeviceKeyID.UUID.String()
	}
	if g.RequestID.Valid {
		out["requestId"] = g.RequestID.UUID.String()
	}
	return out
}

func stringsOrEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// listMachines handles GET /machines. Three reads whatever the number of machines: the list with its owners, request
// counts and signers (ListMachineSummaries), and the grants and the removed SSH accounts of every listed machine. No
// stored envelope is read.
func (s *Server) listMachines(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "mine"
	}
	switch scope {
	case "mine":
	case "all":
		if !p.Admin {
			s.fail(w, forbidden("admin_required"))
			return
		}
	default:
		s.fail(w, badRequest("scope", "scope must be mine or all"))
		return
	}
	rows, err := q.ListMachineSummaries(ctx, db.ListMachineSummariesParams{
		Now: pgTimestamp(s.now()), ListAll: scope == "all", UserID: p.UserID, RoleIds: p.RoleIDs,
	})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	all, err := q.ListGrantsForMachines(ctx, ids)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	grants := map[uuid.UUID][]db.MachineGrant{}
	for _, g := range all {
		grants[g.MachineID] = append(grants[g.MachineID], g)
	}
	removed, err := removedAccountsByMachine(ctx, q, ids)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		m := db.Machine{
			ID: row.ID, Name: row.Name, Kind: row.Kind, OwnerUserID: row.OwnerUserID, PolicyVersion: row.PolicyVersion,
			Hostname: row.Hostname, Os: row.Os, Arch: row.Arch, DaemonVersion: row.DaemonVersion,
			LastOnlineAt: row.LastOnlineAt, Online: row.Online, Transport: row.Transport, DisabledAt: row.DisabledAt,
		}
		a := decideAccess(p, m, grants[row.ID], removed[row.ID], s.now())
		if scope == "all" {
			// Administrators see every machine in full, read-only.
			a.full = true
		}
		out := machineJSON(a, row.AdminLogins)
		if a.full {
			ownerName := row.OwnerName
			if ownerName == "" {
				ownerName = row.OwnerUsername
			}
			s.listExtras(p, a, out, ownerName, row.OwnerUsername, row.SignerUserIds, row.OpenRequests)
		}
		items = append(items, out)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// getMachine handles GET /machines/{id}.
func (s *Server) getMachine(w http.ResponseWriter, r *http.Request, p principal) {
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
	out, err := s.machineDetail(r.Context(), a)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// machineDetail builds the MachineDetail body. Limited views carry no details.
func (s *Server) machineDetail(ctx context.Context, a access) (map[string]any, error) {
	out := machineJSON(a, policyAdminLogins(a.machine.PolicyEnvelope))
	out["capabilities"] = capabilitiesOf(a)
	out["authority"] = nil
	out["pendingAuthorityChange"] = nil
	// SSH readiness is shown to anyone who may log in, a limited view included (PROTOCOL.md 12.5).
	login, logins, sources := sshLoginJSON(a, s.now())
	out["sshLogin"] = login
	out["sshLogins"] = sources
	out["adminAccess"] = adminAccessJSON(a)
	out["sshd"] = nil
	if a.full || login != nil {
		out["sshd"] = sshdJSON(a, logins)
	}
	// The genesis a browser verifies the target against (PROTOCOL.md 12.8). Anyone who may log in to the machine needs
	// it, so it goes to the same callers as sshd. The stored envelope is passed on byte for byte.
	out["genesisBundle"] = nil
	if a.full || login != nil {
		raw, err := s.st.Queries().GetApprovalBundleOfMachine(ctx, uuid.NullUUID{UUID: a.machine.ID, Valid: true})
		if err != nil && !noRows(err) {
			return nil, internalErr(err)
		}
		if err == nil {
			out["genesisBundle"] = rawOrNil(raw)
		}
	}
	if !a.full {
		out["addresses"] = []string{}
		out["services"] = []any{}
		out["grants"] = []any{}
		return out, nil
	}
	q := s.st.Queries()
	services, err := q.ListMachineServices(ctx, a.machine.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	routes, err := q.ListMachineRoutes(ctx, a.machine.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	mounts, err := q.ListServiceMountsForUser(ctx, a.caller.UserID)
	if err != nil {
		return nil, internalErr(err)
	}
	svc := make([]map[string]any, 0, len(services))
	users := activeUserCount(a, s.now())
	for _, sv := range services {
		svc = append(svc, serviceOut(a.machine.ID, users, sv, routes, mounts))
	}
	grantItems := make([]map[string]any, 0, len(a.grants))
	for _, g := range grants.Listed(a.grants, s.now()) {
		grantItems = append(grantItems, s.grantOut(ctx, q, g))
	}
	reductions, err := s.reductionsOut(ctx, q, a.machine.ID)
	if err != nil {
		return nil, err
	}
	out["reductions"] = reductions
	if err := s.machineListExtras(ctx, q, a.caller, a, a.machine, out); err != nil {
		return nil, err
	}
	out["addresses"] = stringsOrEmpty(a.machine.Addresses)
	out["services"] = svc
	out["grants"] = grantItems
	out["inventory"] = inventoryOut(a.machine.Inventory)
	if err := s.machineExtras(ctx, a, out); err != nil {
		return nil, err
	}
	out["pendingCommand"] = rawJSONOrNil(a.machine.PendingCommand)
	health, err := q.ListRouteStateForMachine(ctx, a.machine.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	routeHealth := make([]map[string]any, 0, len(health))
	for _, h := range health {
		routeHealth = append(routeHealth, map[string]any{
			"routeId": h.RouteID.String(), "health": h.Health, "reportedAt": h.ReportedAt.Time.UTC().Format(time.RFC3339),
		})
	}
	out["routeHealth"] = routeHealth
	out["authority"] = authorityJSON(a.machine)
	pending, err := s.pendingAuthorityJSON(ctx, q, a.machine)
	if err != nil {
		return nil, err
	}
	out["pendingAuthorityChange"] = pending
	return out, nil
}

func rawJSONOrNil(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	return v
}

// contractSample turns a relay sample into the API's MetricsSample: the relay's internal payload
// names the time "at", the contract (and the dashboard) "t". Without it every sample failed the
// dashboard's parser, so 即時 stayed at 「正在連線…」 and 24 小時 stayed empty (2026-12-06).
func contractSample(sample map[string]any) map[string]any {
	at, ok := sample["at"]
	if !ok {
		return sample
	}
	out := make(map[string]any, len(sample))
	for key, value := range sample {
		if key != "at" {
			out[key] = value
		}
	}
	if _, has := out["t"]; !has {
		out["t"] = at
	}
	return out
}

// getMetrics handles GET /machines/{id}/metrics. Samples live in relay memory only.
func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.loadAccess(r.Context(), p, id, true); err != nil {
		s.fail(w, err)
		return
	}
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	if rng != "1h" && rng != "24h" {
		s.fail(w, badRequest("range", "range must be 1h or 24h"))
		return
	}
	samples := []map[string]any{}
	if s.metrics != nil {
		window := 24 * time.Hour
		if rng == "1h" {
			window = time.Hour
		}
		got, err := s.metrics.Samples(r.Context(), id, s.now().Add(-window))
		if err != nil {
			s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "metrics_unavailable", title: "Metrics unavailable"})
			return
		}
		for _, sample := range got {
			samples = append(samples, contractSample(sample))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"range": rng, "samples": samples})
}

// streamLive handles GET /machines/{id}/live (server-sent events from relay samples).
func (s *Server) streamLive(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.loadAccess(r.Context(), p, id, true); err != nil {
		s.fail(w, err)
		return
	}
	if s.metrics == nil {
		s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "metrics_unavailable", title: "Metrics unavailable"})
		return
	}
	if err := s.rateLimited("live:"+p.UserID.String(), 10, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.fail(w, internalErr(errors.New("streaming unsupported")))
		return
	}
	// The stream outlives bodyReadTimeout; it has no body to read.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	emit := func(sample map[string]any) {
		raw, _ := json.Marshal(contractSample(sample))
		_, _ = fmt.Fprintf(w, "event: sample\ndata: %s\n\n", raw)
		flusher.Flush()
	}
	// The latest stored sample first, so the page has values before the daemon's next live one.
	if samples, err := s.metrics.Samples(r.Context(), id, s.now().Add(-time.Hour)); err == nil && len(samples) > 0 {
		emit(samples[len(samples)-1])
	} else {
		flusher.Flush()
	}
	// The relay's live stream: watching switches the daemon to 2 s samples (PROTOCOL.md 7). Before,
	// this endpoint only repeated the 60 s history, so a machine without a stored sample in the last
	// minute never produced an event and the dashboard kept reconnecting (「正在連線…」).
	if live, ok := s.metrics.(LiveSource); ok {
		if ch, err := live.Live(r.Context(), id); err == nil {
			for {
				select {
				case <-r.Context().Done():
					return
				case sample, open := <-ch:
					if !open {
						return
					}
					emit(sample)
				}
			}
		}
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			samples, err := s.metrics.Samples(r.Context(), id, s.now().Add(-time.Minute))
			if err != nil || len(samples) == 0 {
				continue
			}
			emit(samples[len(samples)-1])
		}
	}
}

// createCommand handles POST /machines/{id}/commands. The command is queued on the feed and
// delivered by the relay when the machine is online.
func (s *Server) createCommand(w http.ResponseWriter, r *http.Request, p principal) {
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
		Kind    string  `json:"kind"`
		Version *string `json:"version"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	switch body.Kind {
	case "restart", "remove":
		if body.Version != nil {
			s.fail(w, unprocessable("command_version", "version applies to update only"))
			return
		}
	case "update":
		if body.Version == nil || !versionPattern(*body.Version) {
			s.fail(w, unprocessable("command_version", "update needs a version like 1.2.3"))
			return
		}
	default:
		s.fail(w, unprocessable("command_kind", "kind must be restart, update or remove"))
		return
	}
	cmdID := uuid.New()
	pending := map[string]any{"id": cmdID.String(), "kind": body.Kind, "version": body.Version, "queuedAt": s.now()}
	if body.Version != nil {
		pending["version"] = *body.Version
	}
	raw, _ := json.Marshal(pending)
	err = s.st.InTx(r.Context(), func(q *db.Queries) error {
		if len(a.machine.PendingCommand) > 0 {
			return conflict("command_pending", "a command is already queued")
		}
		n, err := q.SetMachinePendingCommand(r.Context(), db.SetMachinePendingCommandParams{PendingCommand: raw, ID: id})
		if err != nil || n == 0 {
			return internalErr(fmt.Errorf("set pending command: %w", err))
		}
		payload := map[string]any{"commandId": cmdID.String(), "commandKind": body.Kind}
		if body.Version != nil {
			payload["version"] = *body.Version
		}
		if _, err := store.AppendFeed(r.Context(), q, "command", &id, payload); err != nil {
			return internalErr(err)
		}
		if err := s.audit(r.Context(), q, p.UserID, &id, "machine.command", body.Kind, payload); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"id": cmdID.String(), "kind": body.Kind, "queued": true})
}

func versionPattern(v string) bool {
	if len(v) > 0 && v[0] == 'v' {
		v = v[1:]
	}
	var a, b, c int
	n, err := fmt.Sscanf(v, "%d.%d.%d", &a, &b, &c)
	return err == nil && n == 3 && fmt.Sprintf("%d.%d.%d", a, b, c) == v
}

// deletionPreview handles GET /machines/{id}/deletion: what deleting the machine will remove.
func (s *Server) deletionPreview(w http.ResponseWriter, r *http.Request, p principal) {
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
	preview, err := s.deletionPreviewFor(r.Context(), s.st.Queries(), a)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) deletionPreviewFor(ctx context.Context, q *db.Queries, a access) (map[string]any, error) {
	routes, err := q.ListMachineRoutes(ctx, a.machine.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	accounts, err := q.ListActiveLocalAccountsForMachine(ctx, a.machine.ID)
	if err != nil {
		return nil, internalErr(err)
	}
	routeItems := make([]map[string]any, 0, len(routes))
	for _, rt := range routes {
		routeItems = append(routeItems, map[string]any{"routeId": rt.RouteID.String(), "host": rt.Host, "service": rt.Service})
	}
	grantItems := []map[string]any{}
	for _, g := range grants.Listed(a.grants, s.now()) {
		if grantActive(g, s.now()) {
			grantItems = append(grantItems, s.grantOut(ctx, q, g))
		}
	}
	accountItems := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		accountItems = append(accountItems, map[string]any{"username": acc.Username, "homeBytes": nil})
	}
	return map[string]any{
		"machineId":     a.machine.ID.String(),
		"routes":        routeItems,
		"grants":        grantItems,
		"localAccounts": accountItems,
		"online":        a.machine.Online,
		"lastSeenAt":    timeOrNil(a.machine.LastOnlineAt),
	}, nil
}

// deleteMachine handles POST /machines/{id}/delete. Deletion is never blocked. Local accounts and
// home directories stay on the machine until hsulabd removes them through its signed ledger.
func (s *Server) deleteMachine(w http.ResponseWriter, r *http.Request, p principal) {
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
		ConfirmName string `json:"confirmName"`
		// AccountRemovalID is the removal that deletes the machine's local accounts (see removalGate).
		AccountRemovalID *uuid.UUID `json:"accountRemovalId"`
		// Accounts is "keep" (the accounts stay on the machine) or "queue" (the removal is delivered when the
		// machine next connects; the machine keeps a tombstone until then).
		Accounts string `json:"accounts"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.ConfirmName != a.machine.Name {
		s.fail(w, unprocessable("confirm_mismatch", "confirmName must match the machine name"))
		return
	}
	if body.Accounts != "" && body.Accounts != "keep" && body.Accounts != "queue" {
		s.fail(w, unprocessable("accounts", "accounts must be keep or queue"))
		return
	}
	var result map[string]any
	err = s.st.InTx(r.Context(), func(q *db.Queries) error {
		routes, err := q.ListMachineRoutes(r.Context(), id)
		if err != nil {
			return internalErr(err)
		}
		grants, err := q.ListActiveGrantsForMachine(r.Context(), id)
		if err != nil {
			return internalErr(err)
		}
		tombstone, err := s.removalGate(r.Context(), q, a.machine, body.AccountRemovalID, body.Accounts)
		if err != nil {
			return err
		}
		if tombstone != nil {
			if err := q.InsertMachineTombstone(r.Context(), *tombstone); err != nil {
				return internalErr(err)
			}
		}
		if _, err := accesschange.Record(r.Context(), q, accesschange.Change{
			Kind: accesschange.KindMachineRemoved, MachineID: id, Actor: p.UserID, ServerTime: s.now(),
		}); err != nil {
			return internalErr(err)
		}
		if err := s.enqueueMachineEvent(r.Context(), q, id, map[string]any{"type": "machine.removed", "machineId": id.String()}); err != nil {
			return err
		}
		if err := s.audit(r.Context(), q, p.UserID, &id, "machine.deleted", a.machine.Name, map[string]any{"revokedGrants": len(grants), "removedRoutes": len(routes)}); err != nil {
			return err
		}
		n, err := q.DeleteMachine(r.Context(), id)
		if err != nil || n == 0 {
			return internalErr(fmt.Errorf("delete machine: %w", err))
		}
		result = map[string]any{
			"machineId": id.String(), "removedRoutes": len(routes), "revokedGrants": len(grants),
			"accountsQueued": tombstone != nil,
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// hostKeysNotReported is the 404 of a machine the caller can see that has not reported host keys yet:
// sshd is not running there (macOS Remote Login off, no openssh-server), or its hsulabd has not sent
// them. Clients tell it from an unknown machine by the code and say what to turn on.
func hostKeysNotReported() error {
	return &problemError{
		status: http.StatusNotFound, code: "host_keys_not_reported", title: "No host keys yet",
		detail: "The machine has not reported SSH host keys. Its sshd may not be running.",
	}
}

// hostKeys handles GET /machines/{id}/ssh-host-keys. The keys come from the machine's signed
// host-keys report, verified when stored (internalfeed reports).
func (s *Server) hostKeys(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if _, err := s.loadAccess(r.Context(), p, id, true); err != nil {
		s.fail(w, err)
		return
	}
	m, err := s.st.Queries().GetMachine(r.Context(), id)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	if len(m.HostKeys) == 0 || len(m.HostKeysEnvelope) == 0 {
		s.fail(w, hostKeysNotReported())
		return
	}
	// The verified payload, with the machine-signed envelope as stored. Clients verify the envelope only.
	var out map[string]json.RawMessage
	if err := json.Unmarshal(m.HostKeys, &out); err != nil {
		s.fail(w, internalErr(err))
		return
	}
	out["envelope"] = json.RawMessage(m.HostKeysEnvelope)
	writeJSON(w, http.StatusOK, out)
}

// enqueueMachineEvent adds a P5 event to the outbox. Pending events of the same type for the same
// machine are coalesced (the sender enforces <= 1 per machine per 60 s; services_changed is exempt).
func (s *Server) enqueueMachineEvent(ctx context.Context, q *db.Queries, machineID uuid.UUID, payload map[string]any) error {
	eventType, _ := payload["type"].(string)
	if eventType == "machine.addresses_changed" {
		if _, err := q.SupersedePendingMachineEvents(ctx, db.SupersedePendingMachineEventsParams{MachineID: machineID, EventType: eventType}); err != nil {
			return internalErr(err)
		}
	}
	return notifybridge.EnqueueMachineEvent(ctx, q, machineID, payload, s.now())
}

// removalGate decides whether a machine may be deleted now, given the account removal that accompanies the
// deletion (dashboard update pass, PROTOCOL.md 12.1a). The machine is removed only after the account removal
// has succeeded, or when the caller queues the removal for when the machine next connects:
//   - no removal: accounts "keep" (or unset) deletes the machine and leaves its accounts on the machine;
//     accounts "queue" needs a removal (422 account_removal_required).
//   - removal succeeded: the machine is deleted.
//   - removal still queued and accounts "queue": the machine is deleted and a tombstone is returned, so the
//     daemon still receives the removal (until the removal's window ends, at most 24 h).
//   - removal still queued with accounts "keep", or failed or expired: 409, so the choice is explicit.
func (s *Server) removalGate(ctx context.Context, q *db.Queries, m db.Machine, removalID *uuid.UUID, accounts string) (*db.InsertMachineTombstoneParams, error) {
	if removalID == nil {
		if accounts == "queue" {
			return nil, unprocessable("account_removal_required", "queueing accounts needs an accountRemovalId")
		}
		return nil, nil
	}
	rm, err := q.GetAccountRemoval(ctx, db.GetAccountRemovalParams{MachineID: m.ID, RemovalID: *removalID})
	if err != nil {
		if noRows(err) {
			return nil, unprocessable("account_removal_unknown", "accountRemovalId is not a removal of this machine")
		}
		return nil, internalErr(err)
	}
	now := s.now()
	queued := rm.Status == "queued" && rm.ExpiresAt.Time.After(now)
	switch {
	case rm.Status == "succeeded":
		return nil, nil
	case queued && accounts == "queue":
		return &db.InsertMachineTombstoneParams{
			MachineID: m.ID, OwnerUserID: m.OwnerUserID, PublicKey: m.PublicKey, NoiseKey: m.NoiseKey,
			RemovalID: rm.RemovalID, ExpiresAt: rm.ExpiresAt,
		}, nil
	case queued:
		return nil, conflict("account_removal_pending", "the account removal is still queued; queue it or wait for its result")
	default:
		return nil, conflict("account_removal_not_done", "the account removal failed or expired")
	}
}
