package api

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Contract fields the dashboard update pass needs (PROTOCOL.md 12.1 U1–U4, 12.1a dashboard update pass).
// Every field is derived from stored state at read time; nothing here is signed or decided by Connect.

// grantOut is the wire shape of a Grant with its display labels: the grantee's name (a person's display
// name or a role's name) and the label of the bound device.
func (s *Server) grantOut(ctx context.Context, q *db.Queries, g db.MachineGrant) map[string]any {
	out := grantJSON(g)
	out["granteeName"] = ""
	out["granteeUsername"] = ""
	if g.GranteeRoleID.Valid {
		if role, err := q.GetDirectoryRole(ctx, g.GranteeRoleID.UUID); err == nil {
			out["granteeName"] = role.Name
		}
	} else if g.GranteeUserID.Valid {
		out["granteeName"], out["granteeUsername"] = directoryNames(ctx, q, g.GranteeUserID.UUID)
	}
	out["deviceLabel"] = nil
	if g.DeviceKeyID.Valid {
		if key, err := q.GetDeviceKey(ctx, g.DeviceKeyID.UUID); err == nil {
			out["deviceLabel"] = key.Label
		}
	}
	return out
}

// serviceOut is the wire shape of a Service with the routes attached to it, the number of people who
// hold an active grant on the machine (per machine in v1: grants are not per service), and the caller's
// mount preference (null when the caller has never set one).
func serviceOut(machineID uuid.UUID, users int, sv db.MachineService, routes []db.DirectoryMachineRoute, mounts []db.UserServiceMount) map[string]any {
	attached := []map[string]any{}
	for _, rt := range routes {
		if rt.Service == sv.Name {
			attached = append(attached, map[string]any{"routeId": rt.RouteID.String(), "host": rt.Host})
		}
	}
	var mounted any
	for _, m := range mounts {
		if m.MachineID == machineID && m.Service == sv.Name {
			mounted = m.Enabled
		}
	}
	return map[string]any{
		"name": sv.Name, "protocol": sv.Protocol, "port": sv.Port, "publicRoute": sv.PublicRoute,
		"routes": attached, "users": users, "mounted": mounted,
	}
}

// activeUserCount counts the distinct users with an active grant on the machine.
func activeUserCount(a access, now time.Time) int {
	seen := map[string]bool{}
	for _, g := range a.grants {
		if g.GranteeUserID.Valid && grantActive(g, now) {
			seen[g.GranteeUserID.UUID.String()] = true
		}
	}
	return len(seen)
}

// machineListExtras adds the list fields of a machine the caller sees in full (machine detail): its owner's names,
// whether the caller may sign it, the open requests the caller may decide, and the expiry of the caller's grant.
func (s *Server) machineListExtras(ctx context.Context, q *db.Queries, p principal, a access, m db.Machine, out map[string]any) error {
	var signers []string
	if doc, ok := decodePolicy(m.PolicyEnvelope); ok {
		for _, sg := range doc.Signers {
			signers = append(signers, sg.UserID)
		}
	}
	var open int64
	if a.canApproveRequests() {
		n, err := q.CountOpenAccessRequestsForMachine(ctx, db.CountOpenAccessRequestsForMachineParams{
			MachineID: uuid.NullUUID{UUID: m.ID, Valid: true}, Now: pgTimestamp(s.now()),
		})
		if err != nil {
			return internalErr(err)
		}
		open = n
	}
	name, username := directoryNames(ctx, q, m.OwnerUserID)
	s.listExtras(p, a, out, name, username, signers, open)
	return nil
}

// listExtras sets the list fields from values read beforehand (GET /machines reads them for every machine at once).
// signers are the user IDs of the current version's signer chains; openRequests the machine's open access requests.
func (s *Server) listExtras(p principal, a access, out map[string]any, ownerName, ownerUsername string, signers []string, openRequests int64) {
	m := a.machine
	out["ownerName"] = ownerName
	out["ownerUsername"] = ownerUsername
	// A pinned signer of a lab machine signs only while they are a current administrator (PROTOCOL.md 12.7).
	out["canSign"] = (m.Kind != kindLab || p.Admin) && slices.Contains(signers, p.UserID.String())
	out["pendingRequestCount"] = int64(0)
	if a.canApproveRequests() {
		out["pendingRequestCount"] = openRequests
	}
	out["myGrantExpiresAt"] = nil
	if id, ok := s.callerGrantID(a).(string); ok && id != "owner" && id != "admin" {
		for _, g := range a.grants {
			if g.ID.String() == id {
				out["myGrantExpiresAt"] = timeOrNil(grants.End(a.grants, g, s.now()))
			}
		}
	}
}

// reductionsOut lists the active reductions of a machine (MachineDetail.reductions).
func (s *Server) reductionsOut(ctx context.Context, q *db.Queries, id uuid.UUID) ([]map[string]any, error) {
	rows, err := activeReductions(ctx, q, id)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, reductionJSON(row.ID, accesschange.ChangeOf(row), row.FeedSeq))
	}
	return out, nil
}

// roleHits returns the directory roles whose name contains q (case-insensitive), for share pickers.
func (s *Server) roleHits(ctx context.Context, q *db.Queries, query string) ([]map[string]any, error) {
	roles, err := q.ListDirectoryRoles(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	needle := strings.ToLower(query)
	out := []map[string]any{}
	for _, r := range roles {
		if strings.Contains(strings.ToLower(r.Name), needle) {
			out = append(out, map[string]any{"id": r.ID.String(), "name": r.Name})
		}
	}
	return out, nil
}
