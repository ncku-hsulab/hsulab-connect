// Package accessview computes each Portal user's AccessView: the machines and services they can
// reach, which the relay pushes to the daemons of the machines they own (PROTOCOL.md 12.1, S6).
// A view is computed when the relay asks for it and is never stored (PROTOCOL.md 12.17); Cache keeps
// the views of the current inputs version.
package accessview

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Entry is one reachable machine. Field names match the relay's AccessView decoding.
type Entry struct {
	MachineID     string    `json:"machineId"`
	MachineName   string    `json:"machineName"`
	NoiseKey      string    `json:"noiseKey"`
	GenesisPolicy string    `json:"genesisPolicy"`
	GrantID       string    `json:"grantId"`
	Services      []Service `json:"services"`
	AnyPort       bool      `json:"anyPort"`
	SSHAccounts   []string  `json:"sshAccounts"`
	SSH           bool      `json:"ssh"`
}

// Service is one service of a reachable machine.
type Service struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	// Enabled is the person's mount preference for the service (D10). Absent preferences mean true.
	Enabled bool `json:"enabled"`
}

// AdminSet is the set of trusted administrators (internal/adminset). The directory's
// admin flag is Portal's record and grants nothing here: a lab admin entry is computed only for a trusted administrator.
type AdminSet = map[uuid.UUID]bool

// Compute builds the view of one owner from the current state. Membership comes from the directory
// mirror: the owner's grants are the grants to the owner's user ID and to every role in the owner's
// role_ids (PROTOCOL.md 12.1a, role grants). Active reductions of each machine are folded in last.
func Compute(ctx context.Context, q *db.Queries, admins AdminSet, owner uuid.UUID) ([]Entry, error) {
	out := []Entry{}
	owned, err := q.ListMachinesOwnedBy(ctx, owner)
	if err != nil {
		return nil, err
	}
	for _, m := range owned {
		// A lab machine belongs to the lab: the enrolling administrator is recorded, not an owner (2026-12-08).
		if m.Kind == kindLab {
			continue
		}
		e, err := entryFor(ctx, q, m, "owner", true, nil, nil)
		if err != nil {
			return nil, err
		}
		reds, err := q.ListActiveReductionsForMachine(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		FoldReductions(&e, owner.String(), reds)
		out = append(out, e)
	}
	grants, err := q.ListActiveGrantsForGrantee(ctx, uuid.NullUUID{UUID: owner, Valid: true})
	if err != nil {
		return nil, err
	}
	roleIDs, err := ownerRoles(ctx, q, owner)
	if err != nil {
		return nil, err
	}
	if len(roleIDs) > 0 {
		roleGrants, err := q.ListActiveGrantsForRoles(ctx, roleIDs)
		if err != nil {
			return nil, err
		}
		grants = append(grants, roleGrants...)
	}
	for _, g := range grants {
		if g.ExpiresAt.Valid && !g.ExpiresAt.Time.After(nowUTC()) {
			continue
		}
		m, err := q.GetMachine(ctx, g.MachineID)
		if err != nil {
			if store.IsNoRows(err) {
				continue
			}
			return nil, err
		}
		if m.OwnerUserID == owner && m.Kind != kindLab {
			continue // the owner already has the full entry
		}
		hasSSH := false
		for _, p := range g.Permissions {
			if p == "SSH" {
				hasSSH = true
			}
		}
		e, err := entryFor(ctx, q, m, g.ID.String(), false, &hasSSH, g.SshAccounts)
		if err != nil {
			return nil, err
		}
		reds, err := q.ListActiveReductionsForMachine(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		granteeID := owner.String()
		if g.GranteeUserID.Valid {
			granteeID = g.GranteeUserID.UUID.String()
		}
		FoldReductions(&e, granteeID, reds)
		out = append(out, e)
	}
	adminEntries, err := labAdminEntries(ctx, q, admins, owner)
	if err != nil {
		return nil, err
	}
	out = append(out, adminEntries...)
	mounts, err := q.ListServiceMountsForUser(ctx, owner)
	if err != nil {
		return nil, err
	}
	off := map[string]bool{}
	for _, mt := range mounts {
		if !mt.Enabled {
			off[mt.MachineID.String()+"/"+mt.Service] = true
		}
	}
	for i := range out {
		for j := range out[i].Services {
			out[i].Services[j].Enabled = !off[out[i].MachineID+"/"+out[i].Services[j].Name]
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MachineID != out[j].MachineID {
			return out[i].MachineID < out[j].MachineID
		}
		return out[i].GrantID < out[j].GrantID
	})
	return out, nil
}

// labAdminEntries returns the "admin" entries of a current administrator: one per lab machine whose
// signed policy lets administrators in (adminsAllowed). SSH accounts are the policy's adminsAllowed.sshAccounts;
// services are listed only when adminsAllowed.tunnel is on. Anyone else gets none.
func labAdminEntries(ctx context.Context, q *db.Queries, admins AdminSet, user uuid.UUID) ([]Entry, error) {
	if !admins[user] {
		return nil, nil
	}
	machines, err := q.ListAllMachines(ctx)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, m := range machines {
		if m.Kind != kindLab || m.DisabledAt.Valid {
			continue
		}
		doc, err := policyOf(m.PolicyEnvelope)
		if err != nil {
			continue
		}
		allowed := doc.AdminsAllowed
		if !allowed.Tunnel && len(allowed.SSHAccounts) == 0 {
			continue
		}
		e, err := entryFor(ctx, q, m, "admin", false, nil, nil)
		if err != nil {
			return nil, err
		}
		if !allowed.Tunnel {
			e.Services = []Service{}
		}
		e.SSH = doc.SSH.Enabled && len(allowed.SSHAccounts) > 0
		e.SSHAccounts = append([]string{}, allowed.SSHAccounts...)
		reds, err := q.ListActiveReductionsForMachine(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		FoldReductions(&e, user.String(), reds)
		out = append(out, e)
	}
	return out, nil
}

// kindLab is the stored kind of a lab machine.
const kindLab = "LAB"

// ownerRoles returns the owner's directory role IDs. An owner missing from the mirror has none.
func ownerRoles(ctx context.Context, q *db.Queries, owner uuid.UUID) ([]uuid.UUID, error) {
	du, err := q.GetDirectoryUser(ctx, owner)
	if err != nil {
		if store.IsNoRows(err) {
			return nil, nil
		}
		return nil, err
	}
	return du.RoleIds, nil
}

// entryFor builds one entry. For the owner, ssh and any-port come from the signed policy and the
// accounts are the machine's local accounts. For a grant, ssh and accounts come from the grant.
func entryFor(ctx context.Context, q *db.Queries, m db.Machine, grantID string, owner bool, grantSSH *bool, grantAccounts []string) (Entry, error) {
	e := Entry{MachineID: m.ID.String(), MachineName: m.Name, GrantID: grantID, SSHAccounts: []string{}}
	if len(m.NoiseKey) == 32 {
		e.NoiseKey = policy.EncodeBase64URL(m.NoiseKey)
	}
	if enr, err := q.GetMachineEnrollment(ctx, m.ID); err == nil && len(enr.GenesisPolicy) > 0 {
		e.GenesisPolicy = policy.EncodeBase64URL(enr.GenesisPolicy)
	}
	services, err := q.ListMachineServices(ctx, m.ID)
	if err != nil {
		return e, err
	}
	e.Services = []Service{}
	for _, s := range services {
		e.Services = append(e.Services, Service{Name: s.Name, Protocol: s.Protocol, Port: int(s.Port), Enabled: true})
	}
	if owner {
		if doc, err := policyOf(m.PolicyEnvelope); err == nil {
			e.AnyPort = doc.OwnerAnyPort
			e.SSH = doc.SSH.Enabled
		}
		accounts, err := q.ListActiveLocalAccountsForMachine(ctx, m.ID)
		if err != nil {
			return e, err
		}
		for _, a := range accounts {
			e.SSHAccounts = append(e.SSHAccounts, a.Username)
		}
		return e, nil
	}
	e.SSH = grantSSH != nil && *grantSSH
	if grantAccounts != nil {
		e.SSHAccounts = append(e.SSHAccounts, grantAccounts...)
	}
	return e, nil
}

// policyOf decodes the payload of a stored machine-policy envelope.
func policyOf(envelope []byte) (policy.MachinePolicy, error) {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return policy.MachinePolicy{}, err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	var doc policy.MachinePolicy
	if err := json.Unmarshal(payload, &doc); err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("policy payload: %w", err)
	}
	return doc, nil
}

func nowUTC() time.Time { return time.Now().UTC() }
