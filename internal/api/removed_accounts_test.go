package api

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func removing(id, account string) []db.AccessChange {
	return []db.AccessChange{{Kind: accesschange.KindRemoveGranteeAccount, Target: id + ":" + account}}
}

// TestFoldRemovedAccount (PROTOCOL.md 12.31): the last account of a grant takes SSH with it. A grant that names no
// account on purpose keeps SSH until its person has no login left.
func TestFoldRemovedAccount(t *testing.T) {
	alice := policy.Grantee{Type: "user", ID: uuid.NewString(), ChainRootKeyID: "root"}
	role := policy.Grantee{Type: "role", ID: uuid.NewString()}
	other := policy.Grantee{Type: "user", ID: uuid.NewString(), ChainRootKeyID: "other"}
	grant := func(who policy.Grantee, perms []string, accounts ...string) policy.Grant {
		return policy.Grant{ID: "g", Grantee: who, Permissions: perms, SSHAccounts: append([]string{}, accounts...)}
	}
	viewSSH := []string{permVIEW, permSSH}
	entry := func(who policy.Grantee, accounts ...string) policy.AccountMap {
		return policy.AccountMap{Grantee: who, Accounts: accounts}
	}
	for _, c := range []struct {
		name     string
		grant    policy.Grant
		mapped   []policy.AccountMap
		removed  string
		perms    []string // nil: the grant is gone
		accounts []string
	}{
		{"last named account", grant(alice, viewSSH, "lab"), []policy.AccountMap{entry(alice, "lab")}, "lab", []string{permVIEW}, nil},
		{"one of two", grant(alice, viewSSH, "lab", "data"), nil, "lab", viewSSH, []string{"data"}},
		{"only SSH", grant(alice, []string{permSSH}, "lab"), nil, "lab", nil, nil},
		{"last account of a role", grant(role, viewSSH, "lab"), nil, "lab", []string{permVIEW}, nil},
		{"unnamed, one of two mapped", grant(alice, viewSSH), []policy.AccountMap{entry(alice, "lab", "data")}, "lab", viewSSH, nil},
		{"unnamed, last mapped", grant(alice, viewSSH), []policy.AccountMap{entry(alice, "lab")}, "lab", []string{permVIEW}, nil},
		{"unnamed, same-name account", grant(alice, viewSSH), nil, "alice", []string{permVIEW}, nil},
		{"unnamed, an account they never had", grant(alice, viewSSH), nil, "lab", viewSSH, nil},
		{"unnamed role", grant(role, viewSSH), nil, "lab", viewSSH, nil},
		{"someone else", grant(other, viewSSH), []policy.AccountMap{entry(other, "lab")}, "lab", viewSSH, nil},
		{"no SSH at all", grant(alice, []string{permVIEW}), nil, "alice", []string{permVIEW}, nil},
	} {
		doc := policy.MachinePolicy{Grants: []policy.Grant{c.grant}}
		doc.SSH.AccountMap = c.mapped
		target := alice.ID
		if c.grant.Grantee == role {
			target = role.ID
		}
		foldReductionsIntoPolicy(&doc, removing(target, c.removed), map[string]string{alice.ID: "alice"})
		if c.perms == nil {
			if len(doc.Grants) != 0 {
				t.Errorf("%s: kept %+v", c.name, doc.Grants)
			}
			continue
		}
		if len(doc.Grants) != 1 || !slices.Equal(doc.Grants[0].Permissions, c.perms) || !slices.Equal(doc.Grants[0].SSHAccounts, c.accounts) || doc.Grants[0].SSHAccounts == nil {
			t.Errorf("%s: got %+v", c.name, doc.Grants)
		}
		if len(doc.SSH.AccountMap) != len(c.mapped) {
			t.Errorf("%s: an account map entry went, so the same-name account would return", c.name)
		}
	}
}

// TestFoldMeshAccounts: the Mesh grant of a share follows the same rule, also after a signed machine policy made the
// reduction permanent and cleared it.
func TestFoldMeshAccounts(t *testing.T) {
	alice, owner, id := uuid.New(), uuid.New(), uuid.New()
	web := docs.Range{Proto: "TCP", From: 8080, To: 8080}
	mesh := func(kind string, ports docs.Ports, accounts ...string) docs.Grant {
		g := docs.Grant{ID: id.String(), Grantee: docs.Grantee{Type: kind}, Ports: ports, SSHAccounts: accounts}
		if kind == "user" {
			g.Grantee.ID = alice.String()
		}
		return g
	}
	row := func(accounts []string, perms ...string) []db.MachineGrant {
		return []db.MachineGrant{{ID: id, GranteeUserID: uuid.NullUUID{UUID: alice, Valid: true}, Permissions: perms, SshAccounts: accounts}}
	}
	both := docs.Ports{Ranges: []docs.Range{web, terminalPort}}
	taken := removedAccountsOf(removing(alice.String(), "lab"))
	for _, c := range []struct {
		name     string
		removed  removedAccounts
		grant    docs.Grant
		held     []db.MachineGrant
		accounts []string
		ports    docs.Ports
	}{
		{"active reduction", taken, mesh("user", both, "lab"), nil, nil, docs.Ports{Ranges: []docs.Range{web}}},
		{"another account stays", taken, mesh("user", both, "lab", "data"), nil, []string{"data"}, both},
		{"the machine policy lost SSH", nil, mesh("user", both, "lab"), row(nil, permVIEW), nil, docs.Ports{Ranges: []docs.Range{web}}},
		{"the machine policy lost one account", nil, mesh("user", both, "lab", "data"), row([]string{"data"}, permSSH), []string{"data"}, both},
		{"the machine policy names none", nil, mesh("user", both, "lab"), row(nil, permSSH), []string{"lab"}, both},
		{"every port is a share of its own", taken, mesh("user", docs.Ports{All: true}, "lab"), nil, nil, docs.Ports{All: true}},
		{"port 22 without an account", taken, mesh("user", both), row(nil, permVIEW), nil, both},
		{"the owner's other machines", removedAccountsOf(removing(owner.String(), "me")), mesh("owner-machines", docs.Ports{All: true}, "me"), nil, nil, docs.Ports{All: true}},
	} {
		before := slices.Clone(c.grant.Ports.Ranges)
		got := c.removed.foldMesh([]docs.Grant{c.grant}, owner.String(), c.held)[0]
		if !slices.Equal(got.SSHAccounts, c.accounts) || got.Ports.All != c.ports.All || !slices.Equal(got.Ports.Ranges, c.ports.Ranges) {
			t.Errorf("%s: got %+v", c.name, got)
		}
		if !slices.Equal(c.grant.Ports.Ranges, before) {
			t.Errorf("%s: the signed policy changed", c.name)
		}
	}
}
