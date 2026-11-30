package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// machineJSON is the wire shape of a Machine (openapi Machine). Limited views fill only the
// fields a lab member may see: name, kind and the request action (D3).
func machineJSON(a access) map[string]any {
	m := a.machine
	out := map[string]any{
		"id":            m.ID.String(),
		"name":          m.Name,
		"kind":          m.Kind,
		"mine":          a.owner,
		"permissions":   a.perms,
		"online":        false,
		"policyVersion": m.PolicyVersion,
		"disabled":      m.DisabledAt.Valid,
		"ownerUserId":   nil,
	}
	if a.perms == nil {
		out["permissions"] = []string{}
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

// listMachines handles GET /machines.
func (s *Server) listMachines(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "mine"
	}
	var machines []db.Machine
	var err error
	switch scope {
	case "mine":
		machines, err = q.ListMachinesVisibleToUser(ctx, db.ListMachinesVisibleToUserParams{UserID: p.UserID, RoleIds: p.RoleIDs})
	case "all":
		if !p.Admin {
			s.fail(w, forbidden("admin_required"))
			return
		}
		machines, err = q.ListAllMachines(ctx)
	default:
		s.fail(w, badRequest("scope", "scope must be mine or all"))
		return
	}
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(machines))
	for _, m := range machines {
		grants, err := q.ListGrantsForMachine(ctx, m.ID)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		a := decideAccess(p, m, grants, s.now())
		if scope == "all" {
			// Administrators see every machine in full, read-only.
			a.full = true
		}
		items = append(items, machineJSON(a))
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
	out := machineJSON(a)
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
	svc := make([]map[string]any, 0, len(services))
	for _, sv := range services {
		svc = append(svc, map[string]any{"name": sv.Name, "protocol": sv.Protocol, "port": sv.Port, "publicRoute": sv.PublicRoute})
	}
	grants := make([]map[string]any, 0, len(a.grants))
	for _, g := range a.grants {
		grants = append(grants, grantJSON(g))
	}
	out["addresses"] = stringsOrEmpty(a.machine.Addresses)
	out["services"] = svc
	out["grants"] = grants
	out["inventory"] = rawJSONOrNil(a.machine.Inventory)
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
		samples = append(samples, got...)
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
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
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
			raw, _ := json.Marshal(samples[len(samples)-1])
			_, _ = fmt.Fprintf(w, "event: sample\ndata: %s\n\n", raw)
			flusher.Flush()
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
	grants := []map[string]any{}
	for _, g := range a.grants {
		if grantActive(g, s.now()) {
			grants = append(grants, grantJSON(g))
		}
	}
	accountItems := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		accountItems = append(accountItems, map[string]any{"username": acc.Username, "homeBytes": nil})
	}
	return map[string]any{
		"machineId":     a.machine.ID.String(),
		"routes":        routeItems,
		"grants":        grants,
		"localAccounts": accountItems,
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
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.ConfirmName != a.machine.Name {
		s.fail(w, unprocessable("confirm_mismatch", "confirmName must match the machine name"))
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
		if _, err := store.AppendFeed(r.Context(), q, "revocation", &id, map[string]any{"revocationKind": "machine_removed"}); err != nil {
			return internalErr(err)
		}
		if err := s.enqueueMachineEvent(r.Context(), q, id, map[string]any{"type": "machine.removed", "machineId": id.String()}); err != nil {
			return err
		}
		if err := s.audit(r.Context(), q, p.UserID, &id, "machine.deleted", a.machine.Name, map[string]any{"revokedGrants": len(grants), "removedRoutes": len(routes)}); err != nil {
			return err
		}
		owners, err := accessview.OwnersOfMachine(r.Context(), q, id)
		if err != nil {
			return internalErr(err)
		}
		n, err := q.DeleteMachine(r.Context(), id)
		if err != nil || n == 0 {
			return internalErr(fmt.Errorf("delete machine: %w", err))
		}
		if err := accessview.Recompute(r.Context(), q, owners); err != nil {
			return internalErr(err)
		}
		result = map[string]any{"machineId": id.String(), "removedRoutes": len(routes), "revokedGrants": len(grants)}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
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
	if len(m.HostKeys) == 0 {
		s.fail(w, notFound())
		return
	}
	// The verified payload, with the machine-signed envelope as stored. Clients verify the envelope only.
	var out map[string]json.RawMessage
	if err := json.Unmarshal(m.HostKeys, &out); err != nil {
		s.fail(w, internalErr(err))
		return
	}
	if len(m.HostKeysEnvelope) == 0 {
		s.fail(w, notFound())
		return
	}
	out["envelope"] = json.RawMessage(m.HostKeysEnvelope)
	writeJSON(w, http.StatusOK, out)
}

// enqueueMachineEvent adds a P5 event to the outbox. Pending events of the same type for the same
// machine are coalesced (<= 1 per machine per 60 s is enforced by the sender).
func (s *Server) enqueueMachineEvent(ctx context.Context, q *db.Queries, machineID uuid.UUID, payload map[string]any) error {
	eventType, _ := payload["type"].(string)
	if eventType == "machine.addresses_changed" {
		if _, err := q.SupersedePendingMachineEvents(ctx, db.SupersedePendingMachineEventsParams{MachineID: machineID, EventType: eventType}); err != nil {
			return internalErr(err)
		}
	}
	return notifybridge.EnqueueMachineEvent(ctx, q, machineID, payload, s.now())
}
