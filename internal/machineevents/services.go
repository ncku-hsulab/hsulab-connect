package machineevents

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Event types of P5 (PROTOCOL.md section 6.1). The dotted form matches the other machine events. The
// services_changed items use "name" and machine.addresses_changed uses "service", as Portal's contract states.
const (
	TypeServicesChanged  = "machine.services_changed"
	TypeAddressesChanged = "machine.addresses_changed"
)

// MaxServicesPerEvent is the most services one services_changed event may carry (Portal's contract).
const MaxServicesPerEvent = 64

// ErrServicesInvalid is returned when a service set cannot be sent as services_changed: too many services, a
// name that is not a DNS label, or a duplicate name. Portal would refuse such an event.
var ErrServicesInvalid = errors.New("machineevents: service set cannot be sent as services_changed")

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$`)

// ValidateServices checks the set against Portal's contract: at most 64 services, names are DNS labels and unique.
func ValidateServices(services []ServiceState) error {
	if len(services) > MaxServicesPerEvent {
		return fmt.Errorf("%w: %d services", ErrServicesInvalid, len(services))
	}
	seen := map[string]bool{}
	for _, s := range services {
		if !dnsLabel.MatchString(s.Name) || seen[s.Name] {
			return fmt.Errorf("%w: name %q", ErrServicesInvalid, s.Name)
		}
		seen[s.Name] = true
	}
	return nil
}

// ServiceState is one service of a machine as its latest accepted policy states it.
type ServiceState struct {
	Name        string
	PublicRoute bool
}

// SameServices reports whether two service sets name the same services with the same publicRoute flags.
// Ports are not part of the event, so a port change alone is not a change.
func SameServices(a, b []ServiceState) bool {
	ka, kb := normalize(a), normalize(b)
	if len(ka) != len(kb) {
		return false
	}
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

func normalize(s []ServiceState) []ServiceState {
	out := append([]ServiceState(nil), s...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ServicesChangedPayload is the full service set of a machine, sorted by name, from the policy at version.
// ownerUserId is the machine's owner: Portal checks that the actor of a route change is the owner or an admin
// (PROTOCOL.md 6.1). Portal builds its state from the complete set, so resending it is harmless. Only these
// members are sent.
func ServicesChangedPayload(machineID, ownerUserID uuid.UUID, version int64, services []ServiceState) map[string]any {
	items := make([]map[string]any, 0, len(services))
	for _, s := range normalize(services) {
		items = append(items, map[string]any{"name": s.Name, "publicRoute": s.PublicRoute})
	}
	return map[string]any{
		"type":          TypeServicesChanged,
		"machineId":     machineID.String(),
		"ownerUserId":   ownerUserID.String(),
		"policyVersion": version,
		"services":      items,
	}
}

// EnqueueServicesChanged queues the full service set of a machine. The event is full state, so only the newest
// matters: pending copies at the same or an older policy version are replaced, and nothing is queued when a pending
// copy already carries a newer version (a resync that read the set before a policy upload must not undo it). The
// sender delivers it at once, without the per-machine interval of the other events.
func EnqueueServicesChanged(ctx context.Context, q *db.Queries, machineID, ownerUserID uuid.UUID, version int64, services []ServiceState) error {
	if version < 1 {
		return fmt.Errorf("%w: policyVersion %d", ErrServicesInvalid, version)
	}
	if err := ValidateServices(services); err != nil {
		return err
	}
	if _, err := q.SupersedeOlderServicesChanged(ctx, db.SupersedeOlderServicesChangedParams{MachineID: machineID, PolicyVersion: version}); err != nil {
		return err
	}
	newer, err := q.HasNewerPendingServicesChanged(ctx, db.HasNewerPendingServicesChangedParams{MachineID: machineID, PolicyVersion: version})
	if err != nil || newer {
		return err
	}
	return notifybridge.EnqueueMachineEvent(ctx, q, machineID, ServicesChangedPayload(machineID, ownerUserID, version, services), time.Time{})
}

// EnqueueServicesResync queues the full service set of every machine with an accepted policy. It runs when
// Connect starts and when the Portal directory's generation goes back (PROTOCOL.md 6, P5). It returns the count.
func EnqueueServicesResync(ctx context.Context, q *db.Queries) (int, error) {
	machines, err := q.ListMachinePolicyVersions(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, m := range machines {
		svcs, err := q.ListMachineServices(ctx, m.ID)
		if err != nil {
			return queued, err
		}
		err = EnqueueServicesChanged(ctx, q, m.ID, m.OwnerUserID, m.PolicyVersion, serviceStates(svcs))
		if errors.Is(err, ErrServicesInvalid) {
			// Stored services come from accepted policies, so this should not happen. One bad machine must not
			// stop the resync of the others or the directory apply that calls it.
			continue
		}
		if err != nil {
			return queued, err
		}
		queued++
	}
	return queued, nil
}

// serviceStates converts the stored services (mirrored from the latest accepted policy).
func serviceStates(rows []db.MachineService) []ServiceState {
	out := make([]ServiceState, 0, len(rows))
	for _, r := range rows {
		out = append(out, ServiceState{Name: r.Name, PublicRoute: r.PublicRoute})
	}
	return out
}

// ServiceStates is serviceStates for callers outside this package.
func ServiceStates(rows []db.MachineService) []ServiceState { return serviceStates(rows) }

// DirectCandidate is the address a service can be reached at directly: the first usable address of the
// machine with the service port. Loopback, unspecified, multicast and link-local addresses are not
// usable. It returns nil when no address is usable.
func DirectCandidate(addresses []string, port int32) *string {
	if port < 1 || port > 65535 {
		return nil
	}
	for _, a := range addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			if ap, perr := netip.ParseAddrPort(a); perr == nil {
				ip = ap.Addr()
			} else {
				continue
			}
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			continue
		}
		s := netip.AddrPortFrom(ip, uint16(port)).String()
		return &s
	}
	return nil
}

// EnqueueAddressesChanged queues one machine.addresses_changed with the machine's current direct candidate
// for every service. It replaces pending copies for that machine.
func EnqueueAddressesChanged(ctx context.Context, q *db.Queries, machineID uuid.UUID) error {
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		return err
	}
	svcs, err := q.ListMachineServices(ctx, machineID)
	if err != nil {
		return err
	}
	items := make([]map[string]any, 0, len(svcs))
	for _, s := range svcs {
		var candidate any
		if c := DirectCandidate(m.Addresses, s.Port); c != nil {
			candidate = *c
		}
		items = append(items, map[string]any{"service": s.Name, "directCandidate": candidate})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["service"].(string) < items[j]["service"].(string) })
	if _, err := q.SupersedePendingMachineEvents(ctx, db.SupersedePendingMachineEventsParams{MachineID: machineID, EventType: TypeAddressesChanged}); err != nil {
		return err
	}
	return notifybridge.EnqueueMachineEvent(ctx, q, machineID, map[string]any{
		"type": TypeAddressesChanged, "machineId": machineID.String(), "services": items,
	}, time.Time{})
}
