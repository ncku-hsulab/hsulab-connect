package internalfeed

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func issueTestEdge(w http.ResponseWriter, r *http.Request) {
	var in struct{ Kind string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	body, _ := jcs.Marshal(map[string]string{
		"type": "hsulab.mesh-edge/1", "kind": in.Kind, "publicKey": policy.HashBase64URL([]byte(in.Kind)),
		"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	_ = json.NewEncoder(w).Encode(meshsigner.Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
}

func testEdgeQuery(kind string) string {
	key, _ := policy.DecodeBase64URL(policy.HashBase64URL([]byte(kind)))
	return "/internal/mesh-edge-view?kind=" + kind + "&key=" + policy.KeyIDFor(key)
}

func TestMeshEdgeViewIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(issueTestEdge))
	defer srv.Close()
	client := meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
	h := WithMeshSigner(nil, nil, client)
	url := testEdgeQuery("gateway")
	for _, tc := range []struct {
		path string
		want int
	}{
		{url + "&key=another", 400},
		{url + "&kind=web-terminal", 400},
		{url + "&machine=other", 400},
		{testEdgeQuery("unknown"), 400},
		{url + "0", 403},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil))
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d", tc.path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	Handler(nil, nil).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, url, nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable signer: %d", w.Code)
	}
}

func TestMeshEdgeViewScopes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	id := uuid.New()
	route := db.MeshGatewayRoutesRow{MachineID: id, Version: 3, RouteID: uuid.New(), Service: "web", Port: 8080}
	other := route
	other.Port = 8081
	stale := route
	stale.Version--
	target := edgeTarget{id: id, version: 3, routes: []db.MeshGatewayRoutesRow{route, other, stale}}
	grant := func(kind string, port uint16) docs.Grant {
		return docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: kind}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: port, To: port}}}, now.Add(-time.Hour))
	}
	web, ssh := grant("gateway", 8080), grant("web-terminal", 22)
	ssh.SSHAccounts = []string{"student"}
	n := &neighborNode{row: db.MeshNeighborNodesRow{ID: id, Version: 3}, grants: map[string]docs.Grant{web.ID: web, ssh.ID: ssh}}
	if g, rs := target.authorized(n, "gateway", now); g != web.ID || len(rs) != 1 || rs[0].RouteId != route.RouteID.String() || rs[0].Port != 8080 || rs[0].Service != "web" {
		t.Fatal("route scope")
	}
	if g, rs := target.authorized(n, "web-terminal", now); g != ssh.ID || len(rs) != 0 {
		t.Fatal("terminal scope")
	}
	ssh.SSHAccounts = nil
	n.grants[ssh.ID] = ssh
	if g, _ := target.authorized(n, "web-terminal", now); g != "" {
		t.Fatal("missing SSH account")
	}
	for _, invalid := range []func(*docs.Grant){
		func(g *docs.Grant) { g.DeviceKey = "other" },
		func(g *docs.Grant) { g.Ports.All = true },
		func(g *docs.Grant) { g.Ports.Ranges = nil },
		func(g *docs.Grant) { g.StartsAt = policy.NewTimestamp(now.Add(time.Second)) },
		func(g *docs.Grant) { ts := policy.NewTimestamp(now); g.ExpiresAt = &ts },
	} {
		bad := web
		invalid(&bad)
		n.grants[web.ID] = bad
		if g, _ := target.authorized(n, "gateway", now); g != "" {
			t.Fatal("invalid gateway grant")
		}
	}
	n.grants[web.ID] = web
	n.row.Version++
	if g, _ := target.authorized(n, "gateway", now); g != "" {
		t.Fatal("mixed policy versions")
	}
}
