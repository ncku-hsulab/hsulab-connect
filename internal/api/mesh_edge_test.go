package api

import (
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestMeshEdgeMigration(t *testing.T) {
	now := time.Unix(1800000000, 0)
	owner := policy.Grantee{Type: "user", ID: "owner", ChainRootKeyID: "owner-root"}
	user := policy.Grantee{Type: "user", ID: "user", ChainRootKeyID: "user-root"}
	old := policy.MachinePolicy{
		OwnerUserID: owner.ID, Signers: []policy.SignerChain{{UserID: owner.ID, RootKeyID: owner.ChainRootKeyID}},
		Services: []policy.Service{
			{Name: "web", PublicRoute: true, Protocol: "HTTP", Port: 8080},
			{Name: "alias", PublicRoute: true, Protocol: "HTTP", Port: 8080},
			{Name: "private", Protocol: "HTTP", Port: 9000},
			{Name: "tcp", PublicRoute: true, Protocol: "TCP", Port: 8081},
			{Name: "ssh", PublicRoute: true, Protocol: "HTTP", Port: 22},
		},
		SSH: policy.SSHPolicy{Enabled: true, PortalCert: true, AccountMap: []policy.AccountMap{
			{Grantee: owner, Accounts: []string{"alice"}},
			{Grantee: user, Accounts: []string{"bob", "ungranted"}},
			{Grantee: policy.Grantee{Type: "user", ID: owner.ID, ChainRootKeyID: "old"}, Accounts: []string{"stale"}},
		}},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{"root"}},
		Grants:        []policy.Grant{{ID: "share", Grantee: user, Permissions: []string{policy.PermSSH}, SSHAccounts: []string{"bob", "unmapped"}}},
	}
	scope := meshEdgeScope(old, nil, now)
	initial := scope.draft(now)
	if len(initial) != 2 || !scope.valid(initial) || initial[0].Grantee.Type != "gateway" || initial[1].Grantee.Type != "web-terminal" ||
		!slices.Equal(initial[0].Ports.Ranges, []docs.Range{{Proto: "TCP", From: 8080, To: 8080}}) ||
		!slices.Equal(initial[1].SSHAccounts, []string{"root", "alice", "bob"}) || !slices.Equal(initial[1].Ports.Ranges, []docs.Range{terminalPort}) {
		t.Fatal("unexpected ingress defaults")
	}
	for _, edit := range []func([]docs.Grant){
		func(g []docs.Grant) { g[0].Ports = docs.Ports{All: true} },
		func(g []docs.Grant) { g[0].Ports.Ranges[0].To++ },
		func(g []docs.Grant) { g[0].Ports.Ranges[0].Proto = "UDP" },
		func(g []docs.Grant) { g[0].Ports.Ranges[0] = docs.Range{Proto: "TCP", From: 9000, To: 9000} },
		func(g []docs.Grant) { g[0].SSHAccounts = []string{"root"} },
		func(g []docs.Grant) { g[1].Ports = g[0].Ports },
		func(g []docs.Grant) { g[1].DeviceKey = "device" },
		func(g []docs.Grant) { g[1].SSHAccounts = []string{"unmapped"} },
		func(g []docs.Grant) { g[1].SSHAccounts = nil },
		func(g []docs.Grant) { g[1] = g[0] },
	} {
		grants := scope.draft(now)
		edit(grants)
		if scope.valid(grants) {
			t.Fatalf("accepted invalid edge grants: %+v", grants)
		}
	}
	if len(scope.narrow([]docs.Grant{})) != 0 {
		t.Fatal("restored removed edge")
	}
	revoked := meshEdgeScope(old, map[string]struct{}{"share": {}}, now)
	reduced := revoked.narrow(initial)
	if revoked.valid(initial) || !revoked.valid(reduced) || !slices.Equal(reduced[1].SSHAccounts, []string{"root", "alice"}) || len(initial[1].SSHAccounts) != 3 {
		t.Fatal("revoked account survived or prior policy mutated")
	}
	foldReductionsIntoPolicy(&old, []db.AccessChange{
		{Kind: accesschange.KindDisablePortalCert},
		{Kind: accesschange.KindUnpublishRoute, Target: "web"},
		{Kind: accesschange.KindRemoveService, Target: "alias"},
	}, nil)
	closed := meshEdgeScope(old, nil, now)
	if len(closed.draft(now)) != 0 || len(closed.narrow(initial)) != 0 || closed.valid(initial) {
		t.Fatal("active reductions did not block migration or stale upload")
	}
}

func TestMeshNextDraftOmitsOnlyRevokedIDs(t *testing.T) {
	user := docs.Grantee{Type: "user", ID: "member"}
	previous := []docs.Grant{
		{ID: "migrated", Grantee: user},
		{ID: "independent", Grantee: user},
		{ID: "other", Grantee: docs.Grantee{Type: "role", ID: "team"}},
	}
	scope := meshEdges{}
	next := scope.nextDraft(previous, map[string]struct{}{"migrated": {}})
	if len(next) != 2 || next[0].ID != "independent" || next[1].ID != "other" {
		t.Fatal("revoked grant survived or another grant was removed")
	}
	if previous[0].ID != "migrated" || previous[2].ID != "other" {
		t.Fatal("draft mutated the signed policy")
	}
	empty := scope.nextDraft(previous[:1], map[string]struct{}{"migrated": {}})
	if empty == nil || len(empty) != 0 {
		t.Fatal("the final revocation must leave an explicit empty grant list")
	}
}

func TestMeshEdgeNoImplicitSSH(t *testing.T) {
	now := time.Unix(1800000000, 0)
	expired := policy.NewTimestamp(now)
	user := policy.Grantee{Type: "user", ID: "user", ChainRootKeyID: "root"}
	doc := policy.MachinePolicy{
		SSH: policy.SSHPolicy{Enabled: true, PortalCert: true, AccountMap: []policy.AccountMap{{Grantee: user, Accounts: []string{"alice"}}}},
		Grants: []policy.Grant{
			{ID: "expired", Grantee: user, Permissions: []string{policy.PermSSH}, SSHAccounts: []string{"alice"}, ExpiresAt: &expired},
			{ID: "bound", Grantee: user, Permissions: []string{policy.PermSSH}, SSHAccounts: []string{"alice"}, DeviceKey: "laptop"},
			{ID: "view", Grantee: user, Permissions: []string{"VIEW"}, SSHAccounts: []string{"alice"}},
		},
	}
	if len(meshEdgeScope(doc, nil, now).draft(now)) != 0 {
		t.Fatal("dormant mappings or unrelated permissions became terminal access")
	}
	doc.AdminsAllowed.SSHAccounts = []string{"root"}
	doc.SSH.Enabled = false
	if len(meshEdgeScope(doc, nil, now).draft(now)) != 0 {
		t.Fatal("disabled SSH became terminal access")
	}
}
