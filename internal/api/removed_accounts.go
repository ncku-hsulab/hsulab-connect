package api

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// removedAccounts are the SSH accounts the active remove_grantee_account reductions of one machine take away, by grantee
// ID (PROTOCOL.md 12.31). An SSH grant that names no account lets its grantee log in as every account of theirs, the
// same-name one included, so taking the last named account from a grant takes SSH itself, never only the name.
type removedAccounts map[string][]string

func removedAccountsOf(reds []db.AccessChange) removedAccounts {
	out := removedAccounts{}
	for _, rd := range reds {
		if rd.Kind != accesschange.KindRemoveGranteeAccount {
			continue
		}
		if id, account, ok := accesschange.GranteeOf(rd.Target); ok {
			out[id] = append(out[id], account)
		}
	}
	return out
}

func activeRemovedAccounts(ctx context.Context, q *db.Queries, machineID uuid.UUID) (removedAccounts, error) {
	reds, err := activeReductions(ctx, q, machineID)
	if err != nil {
		return nil, err
	}
	return removedAccountsOf(reds), nil
}

// removedAccountsByMachine is activeRemovedAccounts for many machines in one read.
func removedAccountsByMachine(ctx context.Context, q *db.Queries, machineIDs []uuid.UUID) (map[uuid.UUID]removedAccounts, error) {
	reds, err := q.ListActiveReductionsForMachines(ctx, machineIDs)
	if err != nil {
		return nil, err
	}
	byMachine := map[uuid.UUID][]db.AccessChange{}
	for _, rd := range reds {
		byMachine[rd.MachineID.UUID] = append(byMachine[rd.MachineID.UUID], rd)
	}
	out := make(map[uuid.UUID]removedAccounts, len(byMachine))
	for id, rows := range byMachine {
		out[id] = removedAccountsOf(rows)
	}
	return out, nil
}

// left returns the accounts the grantee keeps. The input is not modified.
func (r removedAccounts) left(granteeID string, accounts []string) []string {
	return slices.DeleteFunc(slices.Clone(accounts), func(a string) bool { return slices.Contains(r[granteeID], a) })
}

// narrow applies the reductions to the permissions and named accounts of one grant. A grant that names no account comes
// back as it is: which logins it gives depends on the account map (loginSources and foldReductionsIntoPolicy).
func (r removedAccounts) narrow(granteeID string, permissions, accounts []string) (perms, named []string) {
	named = r.left(granteeID, accounts)
	if len(accounts) > 0 && len(named) == 0 {
		return withoutString(permissions, permSSH), named
	}
	return permissions, named
}

// mapped returns the account map as it is now. An emptied entry stays, so the same-name account does not take its place.
// The input is not modified.
func (r removedAccounts) mapped(entries []policy.AccountMap) []policy.AccountMap {
	out := slices.Clone(entries)
	for i, e := range out {
		out[i].Accounts = r.left(e.Grantee.ID, e.Accounts)
	}
	return out
}

// held returns the grant rows as the machine applies them now. The input is not modified.
func (r removedAccounts) held(grants []db.MachineGrant) []db.MachineGrant {
	if len(r) == 0 {
		return grants
	}
	out := slices.Clone(grants)
	for i, g := range out {
		id := g.GranteeUserID.UUID
		if g.GranteeRoleID.Valid {
			id = g.GranteeRoleID.UUID
		}
		out[i].Permissions, out[i].SshAccounts = r.narrow(id.String(), g.Permissions, g.SshAccounts)
	}
	return out
}

// soleLogin reports whether account is the only login an SSH grant without named accounts gives its grantee: the
// accounts the map lists for them, or for a person the map names nowhere the account called like their username
// (PROTOCOL.md 12.5).
func soleLogin(doc *policy.MachinePolicy, who policy.Grantee, username, account string) bool {
	mapped := false
	var logins []string
	for _, m := range doc.SSH.AccountMap {
		if m.Grantee.Type != who.Type || m.Grantee.ID != who.ID {
			continue
		}
		mapped = true
		if m.Grantee.ChainRootKeyID == who.ChainRootKeyID {
			logins = append(logins, m.Accounts...)
		}
	}
	if own, ok := policy.DefaultSSHAccount(username); ok && !mapped && who.Type == "user" {
		logins = []string{own}
	}
	return len(logins) > 0 && !slices.ContainsFunc(logins, func(a string) bool { return a != account })
}

// removeAccount folds one remove_grantee_account reduction into a draft. username is the grantee's, empty for a role. A
// grant left without any permission goes: a policy may not carry one.
func removeAccount(doc *policy.MachinePolicy, granteeID, account, username string) {
	taken := removedAccounts{granteeID: {account}}
	for i := range doc.Grants {
		g := &doc.Grants[i]
		if g.Grantee.ID != granteeID || !slices.Contains(g.Permissions, permSSH) {
			continue
		}
		if len(g.SSHAccounts) == 0 && soleLogin(doc, g.Grantee, username, account) {
			g.Permissions = withoutString(g.Permissions, permSSH)
		} else {
			g.Permissions, g.SSHAccounts = taken.narrow(granteeID, g.Permissions, g.SSHAccounts)
		}
	}
	doc.Grants = slices.DeleteFunc(doc.Grants, func(g policy.Grant) bool { return len(g.Permissions) == 0 })
	doc.SSH.AccountMap = taken.mapped(doc.SSH.AccountMap)
}

// meshLogins returns the SSH accounts a signed Mesh grant still gives. A share keeps its ID in both policies, so its Mesh
// grant never names more than the machine-policy grant of that ID allows now.
func (r removedAccounts) meshLogins(g docs.Grant, owner string, held []db.MachineGrant) []string {
	who := g.Grantee.ID
	switch g.Grantee.Type {
	case "owner-machines":
		who = owner
	case "user", "role":
	default:
		return g.SSHAccounts
	}
	accounts := r.left(who, g.SSHAccounts)
	i := slices.IndexFunc(held, func(h db.MachineGrant) bool { return h.ID.String() == g.ID })
	if i < 0 {
		return accounts
	}
	if !slices.Contains(held[i].Permissions, permSSH) {
		return nil
	}
	if named := held[i].SshAccounts; len(named) > 0 {
		accounts = slices.DeleteFunc(accounts, func(a string) bool { return !slices.Contains(named, a) })
	}
	return accounts
}

// foldMesh applies meshLogins to a Mesh draft. A grant that loses its last account loses the SSH port that came with it;
// a wider range or "all" stays, because that is a port share of its own.
func (r removedAccounts) foldMesh(grants []docs.Grant, owner string, held []db.MachineGrant) []docs.Grant {
	out := slices.Clone(grants)
	for i, g := range out {
		accounts := r.meshLogins(g, owner, held)
		if len(accounts) == len(g.SSHAccounts) {
			continue
		}
		out[i].SSHAccounts = accounts
		if len(accounts) == 0 && !g.Ports.All {
			out[i].Ports.Ranges = slices.DeleteFunc(slices.Clone(g.Ports.Ranges), func(p docs.Range) bool { return p == terminalPort })
		}
	}
	return out
}
