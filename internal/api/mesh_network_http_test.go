package api_test

import (
	"net/http"
	"testing"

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
