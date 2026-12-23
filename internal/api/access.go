package api

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Machine kinds and permissions as stored.
const (
	kindLab      = "LAB"
	kindPersonal = "PERSONAL"
	permVIEW     = "VIEW"
	permFORWARD  = "FORWARD"
	permSSH      = "SSH"
	statusActive = "ACTIVE"
)

var allPerms = []string{permVIEW, permFORWARD, permSSH}

// access is the caller's view of one machine, decided once per request.
type access struct {
	// caller is the authenticated person the access was decided for.
	caller  principal
	machine db.Machine
	owner   bool
	admin   bool
	// full is true when the caller may see details: owner, administrator, or a VIEW grant.
	// A lab machine without full access is listed with its name and the request action only (D3).
	full  bool
	perms []string
	// grants visible to the caller: all grants for owners and administrators, the caller's own otherwise. The accounts in
	// removed are already taken from them.
	grants []db.MachineGrant
	// removed are the SSH accounts taken away without a signature (PROTOCOL.md 12.31).
	removed removedAccounts
}

// granteeMatches reports whether a grant names the caller directly or through a role.
func granteeMatches(p principal, g db.MachineGrant) bool {
	if g.GranteeUserID.Valid && g.GranteeUserID.UUID == p.UserID {
		return true
	}
	if g.GranteeRoleID.Valid {
		for _, r := range p.RoleIDs {
			if r == g.GranteeRoleID.UUID {
				return true
			}
		}
	}
	return false
}

// grantActive is true when the grant is not revoked and not expired.
func grantActive(g db.MachineGrant, now time.Time) bool { return grants.Active(g, now) }

// decideAccess computes the caller's access from the machine, its grant mirror and the SSH accounts taken away since.
func decideAccess(p principal, m db.Machine, grants []db.MachineGrant, removed removedAccounts, now time.Time) access {
	a := access{caller: p, machine: m, owner: isOwner(m, p.UserID), admin: p.Admin, removed: removed}
	grants = removed.held(grants)
	seen := map[string]bool{}
	if a.owner {
		a.perms = append(a.perms, allPerms...)
		for _, perm := range allPerms {
			seen[perm] = true
		}
	}
	var own []db.MachineGrant
	for _, g := range grants {
		if !granteeMatches(p, g) {
			continue
		}
		own = append(own, g)
		if !grantActive(g, now) {
			continue
		}
		for _, perm := range g.Permissions {
			if !seen[perm] {
				seen[perm] = true
				a.perms = append(a.perms, perm)
			}
		}
	}
	if a.owner || a.admin {
		a.grants = grants
	} else {
		a.grants = own
	}
	// Administrators get no implicit permissions: only their own grants count.
	a.full = a.owner || a.admin || seen[permVIEW]
	return a
}

// isOwner reports whether user owns the machine. A lab machine belongs to the lab: the administrator who
// enrolled it is recorded (ownerUserId, for display) but holds no owner rights. Current administrators act
// on it through their admin role instead (2026-12-08).
func isOwner(m db.Machine, user uuid.UUID) bool {
	return m.Kind != kindLab && m.OwnerUserID == user
}

// labAdmin is true for a current administrator on a lab machine.
func (a access) labAdmin() bool { return a.admin && a.machine.Kind == kindLab }

// adminLogin is the login a current administrator gets on a machine whose signed policy lets administrators log in:
// adminsAllowed.sshAccounts under the "admin" pseudo-grant, on a lab machine or on a personal machine whose owner
// signed it (PROTOCOL.md 12.28). ok is false for anyone else, and when the policy offers none. Root is one of those
// accounts only when the policy lists it.
func adminLogin(a access, doc policy.MachinePolicy) (sshLogin, bool) {
	if !a.admin || !offersAdminLogins(doc) {
		return sshLogin{}, false
	}
	return sshLogin{GrantID: "admin", Accounts: dedupe(doc.AdminsAllowed.SSHAccounts), Source: sourceAdmin}, true
}

// loadAccess reads the machine and its grants and decides the caller's access.
// Machines the caller may not see are reported as not found, except lab machines (listed to all).
func (s *Server) loadAccess(ctx context.Context, p principal, id uuid.UUID, requireFull bool) (access, error) {
	q := s.st.Queries()
	m, err := q.GetMachine(ctx, id)
	if err != nil {
		if noRows(err) {
			return access{}, notFound()
		}
		return access{}, internalErr(err)
	}
	grants, err := q.ListGrantsForMachine(ctx, m.ID)
	if err != nil {
		return access{}, internalErr(err)
	}
	removed, err := activeRemovedAccounts(ctx, q, m.ID)
	if err != nil {
		return access{}, err
	}
	a := decideAccess(p, m, grants, removed, s.now())
	if !a.full && (m.Kind != kindLab || requireFull) {
		return access{}, notFound()
	}
	return a, nil
}

// canManage is true for owners, and for administrators of lab machines and any machine
// for the reduce-access operations (commands, deletion). Increases of access need signatures
// and are gated separately.
func (a access) canManage() bool { return a.owner || a.admin }

// canApproveRequests is true for the owner, and for administrators of lab machines (any signer).
func (a access) canApproveRequests() bool {
	return a.owner || (a.admin && a.machine.Kind == kindLab)
}

// Capability names a caller holds on one machine (MachineDetail.capabilities, PROTOCOL.md 12.1b). capabilitiesOf is
// the one place that maps the access struct to them, so UIs read the list and do not infer rights from kind, owner or role.
const (
	capViewAll  = "view_all" // sees the full machine: owner, administrator, or a VIEW grant (access.full)
	capReduce   = "reduce"   // reduces access, runs commands, deletes the machine (access.canManage)
	capSign     = "sign"     // a current signer: signs policy versions (access.canApproveRequests)
	capApprove  = "approve"  // decides access requests (access.canApproveRequests)
	capHandover = "handover" // proposes or cancels a change of authority (access.canApproveRequests)
)

// capabilitiesOf lists the caller's capabilities on the machine. sign, approve and handover follow one rule today (the
// owner of a personal machine, any current administrator of a lab machine); they are separate names so each UI offers the
// action it names. The list is empty for a caller with no access, and never lists a right the access struct does not hold.
func capabilitiesOf(a access) []string {
	out := []string{}
	if a.full {
		out = append(out, capViewAll)
	}
	if a.canManage() {
		out = append(out, capReduce)
	}
	if a.canApproveRequests() {
		out = append(out, capSign, capApprove, capHandover)
	}
	return out
}

// hasPerm reports whether the caller holds perm on the machine through an active grant or ownership.
func (a access) hasPerm(perm string) bool {
	for _, p := range a.perms {
		if p == perm {
			return true
		}
	}
	return false
}

// grantsWith lists the caller's active grants that carry perm.
func (a access) grantsWith(perm string, now time.Time) []db.MachineGrant {
	var out []db.MachineGrant
	for _, g := range a.grants {
		if granteeMatches(a.caller, g) && grantActive(g, now) && slices.Contains(g.Permissions, perm) {
			out = append(out, g)
		}
	}
	return out
}

// wouldGain reports whether a grant of perms until end (nil: permanent) gives the caller a permission they do not hold,
// or one of them for longer than every grant they hold. A permission held permanently cannot be extended.
func (a access) wouldGain(perms []string, end *time.Time, now time.Time) bool {
	return slices.ContainsFunc(perms, func(perm string) bool {
		if !a.hasPerm(perm) {
			return true
		}
		return !slices.ContainsFunc(a.grantsWith(perm, now), func(g db.MachineGrant) bool {
			return !g.ExpiresAt.Valid || (end != nil && !end.After(g.ExpiresAt.Time))
		})
	})
}

func noRows(err error) bool { return err != nil && store.IsNoRows(err) }

func textOrNil(t pgtype.Text) *string {
	if !t.Valid {
		return nil
	}
	s := t.String
	return &s
}

func timeOrNil(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}
