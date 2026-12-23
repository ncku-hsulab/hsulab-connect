package api

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestSameNameDefault covers the same-name default of principalsFor (PROTOCOL.md 12.5): it stands in only
// when the account map names the caller nowhere, a grant's sshAccounts still narrow it, reserved and
// non-POSIX usernames never map, and shared-server creation (mappedPrincipals) never uses it.
func TestSameNameDefault(t *testing.T) {
	now := time.Now()
	role := uuid.New()
	alice := principal{UserID: uuid.New(), Username: "alice", RoleIDs: []uuid.UUID{role}}
	userMap := func(id uuid.UUID, accounts ...string) policy.AccountMap {
		return policy.AccountMap{Grantee: policy.Grantee{Type: "user", ID: id.String()}, Accounts: accounts}
	}
	doc := func(m ...policy.AccountMap) policy.MachinePolicy {
		var d policy.MachinePolicy
		d.SSH.AccountMap = m
		return d
	}
	grant := func(accounts ...string) db.MachineGrant {
		return db.MachineGrant{
			ID: uuid.New(), GranteeUserID: uuid.NullUUID{UUID: alice.UserID, Valid: true},
			Permissions: []string{permSSH}, SshAccounts: accounts,
			ExpiresAt: pgtype.Timestamptz{Time: now.Add(time.Hour), Valid: true},
		}
	}
	cases := []struct {
		name     string
		p        principal
		doc      policy.MachinePolicy
		grants   []db.MachineGrant
		owner    bool
		want     []string
		sameName bool
	}{
		{"owner, empty map", alice, doc(), nil, true, []string{"alice"}, true},
		{"owner, mapped", alice, doc(userMap(alice.UserID, "lab")), nil, true, []string{"lab"}, false},
		{"other person mapped only", alice, doc(userMap(uuid.New(), "bob")), nil, true, []string{"alice"}, true},
		{"role entry replaces default", alice, doc(policy.AccountMap{Grantee: policy.Grantee{Type: "role", ID: role.String()}, Accounts: []string{"shared"}}), nil, true, []string{"shared"}, false},
		{"grant without accounts", alice, doc(), []db.MachineGrant{grant()}, false, []string{"alice"}, true},
		{"grant naming the default", alice, doc(), []db.MachineGrant{grant("alice", "x")}, false, []string{"alice"}, true},
		{"grant naming other accounts", alice, doc(), []db.MachineGrant{grant("x")}, false, nil, false},
		{"one grant without accounts, one with", alice, doc(userMap(alice.UserID, "lab", "x")), []db.MachineGrant{grant(), grant("x")}, false, []string{"lab", "x"}, false},
		{"reserved username", principal{UserID: alice.UserID, Username: "root"}, doc(), nil, true, nil, false},
		{"underscore username", principal{UserID: alice.UserID, Username: "_www"}, doc(), nil, true, nil, false},
		{"non-POSIX username", principal{UserID: alice.UserID, Username: "Alice.Chen"}, doc(), nil, true, nil, false},
	}
	for _, c := range cases {
		got := principalsFor(c.p, c.doc, c.grants, c.owner, now)
		if !equalStrings(got.Accounts, c.want) || got.SameName != c.sameName {
			t.Errorf("%s: got %v sameName=%v, want %v sameName=%v", c.name, got.Accounts, got.SameName, c.want, c.sameName)
		}
	}
	if got := mappedPrincipals(alice, doc(), nil, true, now); len(got.Accounts) != 0 || got.SameName {
		t.Errorf("mappedPrincipals used the default: %+v", got)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
