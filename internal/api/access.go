package api

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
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
	// grants visible to the caller: all grants for owners and administrators, the caller's own otherwise.
	grants []db.MachineGrant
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
func grantActive(g db.MachineGrant, now time.Time) bool {
	if g.RevokedAt.Valid {
		return false
	}
	return !g.ExpiresAt.Valid || g.ExpiresAt.Time.After(now)
}

// decideAccess computes the caller's access from the machine and its grant mirror.
func decideAccess(p principal, m db.Machine, grants []db.MachineGrant, now time.Time) access {
	a := access{caller: p, machine: m, owner: isOwner(m, p.UserID), admin: p.Admin}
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

// adminLogin is the root-style login an administrator gets on a lab machine: the signed policy's
// adminsAllowed.sshAccounts under the "admin" pseudo-grant. ok is false when the policy offers none.
func adminLogin(a access, doc policy.MachinePolicy) (sshLogin, bool) {
	if !a.labAdmin() || !doc.SSH.Enabled || len(doc.AdminsAllowed.SSHAccounts) == 0 {
		return sshLogin{}, false
	}
	return sshLogin{GrantID: "admin", Accounts: dedupe(doc.AdminsAllowed.SSHAccounts)}, true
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
	a := decideAccess(p, m, grants, s.now())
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

// hasPerm reports whether the caller holds perm on the machine through an active grant or ownership.
func (a access) hasPerm(perm string) bool {
	for _, p := range a.perms {
		if p == perm {
			return true
		}
	}
	return false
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
