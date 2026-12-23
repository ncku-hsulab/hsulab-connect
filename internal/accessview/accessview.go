// Package accessview computes each Portal user's AccessView: the services the daemons of the machines they own may
// mount (PROTOCOL.md 12.1, S6, 12.24). A daemon opens streams with its MACHINE key, which a target lets forward only
// to declared services: on the owner's other personal machines, and through the owner's user and role grants that
// carry FORWARD. Any other port, SSH and administrator access are refused for it, so the view lists none of them.
// A view is computed when the relay asks for it and is never stored (PROTOCOL.md 12.17); Cache keeps the views of the
// current inputs version.
package accessview

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Entry is one machine with services the owner's daemons may mount. Field names match the relay's AccessView decoding.
type Entry struct {
	MachineID     string    `json:"machineId"`
	MachineName   string    `json:"machineName"`
	NoiseKey      string    `json:"noiseKey"`
	GenesisPolicy string    `json:"genesisPolicy"`
	GrantID       string    `json:"grantId"`
	Services      []Service `json:"services"`
}

// Service is one declared service of a machine.
type Service struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	// Enabled is the person's mount preference for the service (D10). Absent preferences mean true.
	Enabled bool `json:"enabled"`
}

// Compute builds the view of one owner from the current state: an "owner" entry for each of the owner's personal
// machines, and an entry for each live grant with FORWARD to the owner's user ID or one of the owner's roles
// (PROTOCOL.md 12.1a, role grants), without the grants another one stands for (oneShare). Active reductions are folded in.
// An entry without services is left out.
func Compute(ctx context.Context, q *db.Queries, owner uuid.UUID) ([]Entry, error) {
	out := []Entry{}
	add := func(m db.Machine, grantID string) error {
		e, err := entryFor(ctx, q, m, grantID)
		if err != nil {
			return err
		}
		reds, err := q.ListActiveReductionsForMachine(ctx, m.ID)
		if err != nil {
			return err
		}
		FoldReductions(&e, reds)
		if len(e.Services) > 0 {
			out = append(out, e)
		}
		return nil
	}
	owned, err := q.ListMachinesOwnedBy(ctx, owner)
	if err != nil {
		return nil, err
	}
	for _, m := range owned {
		// A lab machine belongs to the lab: the enrolling administrator is recorded, not an owner (2026-12-08).
		if m.Kind == kindLab {
			continue
		}
		if err := add(m, "owner"); err != nil {
			return nil, err
		}
	}
	held, err := q.ListActiveGrantsForGrantee(ctx, uuid.NullUUID{UUID: owner, Valid: true})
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
		held = append(held, roleGrants...)
	}
	for _, g := range oneShare(held, nowUTC()) {
		m, err := q.GetMachine(ctx, g.MachineID)
		if err != nil {
			if store.IsNoRows(err) {
				continue
			}
			return nil, err
		}
		if m.OwnerUserID == owner && m.Kind != kindLab {
			continue // the owner entry already lists every declared service
		}
		if err := add(m, g.ID.String()); err != nil {
			return nil, err
		}
	}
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

// oneShare keeps the live FORWARD grants worth an entry. Every grant of a machine opens the same services, so a person's
// grant is left out while another of theirs does the same on the same devices: a second entry would mount every service
// twice, possibly through a grant this device cannot use. A device-bound grant thus waits until the one that works on
// every device has ended (PROTOCOL.md 12.29). Role grants always keep their entry.
func oneShare(held []db.MachineGrant, now time.Time) []db.MachineGrant {
	live := slices.DeleteFunc(slices.Clone(held), func(g db.MachineGrant) bool {
		return !grants.Active(g, now) || !slices.Contains(g.Permissions, "FORWARD")
	})
	// Only FORWARD matters for a mount: an extension that also adds SSH is no second set of services.
	forward := func(g db.MachineGrant) db.MachineGrant {
		g.Permissions, g.SshAccounts = []string{"FORWARD"}, nil
		return g
	}
	return slices.DeleteFunc(slices.Clone(live), func(g db.MachineGrant) bool {
		return slices.ContainsFunc(live, func(o db.MachineGrant) bool { return grants.StandsFor(forward(o), forward(g)) })
	})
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

// entryFor builds one entry with the machine's declared services.
func entryFor(ctx context.Context, q *db.Queries, m db.Machine, grantID string) (Entry, error) {
	e := Entry{MachineID: m.ID.String(), MachineName: m.Name, GrantID: grantID, Services: []Service{}}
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
	for _, s := range services {
		e.Services = append(e.Services, Service{Name: s.Name, Protocol: s.Protocol, Port: int(s.Port), Enabled: true})
	}
	return e, nil
}

func nowUTC() time.Time { return time.Now().UTC() }
