package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api/gen"
)

func TestNetworkMemberAccess(t *testing.T) {
	f := newFixture(t)
	const path = "/api/v1/mesh-network"
	machine := f.enrollMachine("owner", "private-host", "PERSONAL")
	f.expect(f.call(http.MethodGet, path, "", nil), http.StatusUnauthorized, "network needs a member")
	f.expect(f.call(http.MethodGet, path, "disabled", nil), http.StatusForbidden, "disabled account")
	res := f.call(http.MethodGet, path, "member", nil)
	f.expect(res, http.StatusOK, "member map")
	var graph gen.MeshNetwork
	mustJSON(t, res.body, &graph)
	if len(graph.Nodes) != 1 || graph.Nodes[0].Id != machine || graph.Nodes[0].CanOpen || len(graph.Grants) != 0 || res.header.Get("Cache-Control") != "no-store" {
		t.Fatal("incorrect network projection")
	}
	f.expect(f.call(http.MethodGet, "/api/v1/machines/"+machine.String(), "member", nil), http.StatusNotFound, "map did not grant access")
}

// A member without a machine sees the ports shared with them and with their
// role over the API. Another member's map does not change.
func TestNetworkSharesWithoutAMachine(t *testing.T) {
	f := newFixture(t)
	m := f.enrollMachine("owner", "shared-host", "PERSONAL")
	grantee := f.users["grantee"]
	port := docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 9000, To: 9000}}}
	mesh := f.meshDraftOf("owner", m)
	mesh.Grants = []docs.Grant{
		docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)}, port, time.Now().Add(-time.Minute)),
		docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "role", ID: f.roleLab.String()}, port, time.Now().Add(-time.Minute)),
	}
	f.expect(f.uploadMesh("owner", m, mesh), http.StatusCreated, "share a port")
	// The map lists machines whose owner has a Passkey root, as Portal requires.
	f.exec("UPDATE user_device_keys SET kind = 'PASSKEY' WHERE id = $1", f.users["owner"].dkID)
	read := func(name string) gen.MeshNetwork {
		t.Helper()
		r := f.call(http.MethodGet, "/api/v1/mesh-network", name, nil)
		f.expect(r, http.StatusOK, "map as "+name)
		var graph gen.MeshNetwork
		mustJSON(t, r.body, &graph)
		return graph
	}
	graph := read("grantee")
	if len(graph.Selectors) != 2 || len(graph.Grants) != 2 {
		t.Fatalf("grantee sees %+v", graph)
	}
	labels := map[string]bool{}
	for _, s := range graph.Selectors {
		if s.Mine == nil || !*s.Mine || len(s.Members) != 0 {
			t.Fatalf("selector %+v", s)
		}
		labels[s.Label] = true
	}
	if !labels["grantee"] || !labels["lab-members"] {
		t.Fatalf("labels %v", labels)
	}
	for _, name := range []string{"member", "admin", "owner"} {
		if g := read(name); len(g.Nodes) != 1 || len(g.Selectors) != 0 || len(g.Grants) != 0 {
			t.Fatalf("%s sees %+v", name, g)
		}
	}
}
