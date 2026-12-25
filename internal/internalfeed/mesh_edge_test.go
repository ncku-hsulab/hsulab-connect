package internalfeed

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestMeshEdgeProjection(t *testing.T) {
	var calls atomic.Int32
	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var in struct{ Kind string }
		if r.URL.Path != meshsigner.EdgePath || json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("invalid edge request")
		}
		if in.Kind == "gateway" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := jcs.Marshal(map[string]string{
			"type": "hsulab.mesh-edge/1", "kind": in.Kind, "publicKey": policy.HashBase64URL([]byte("test-key")),
			"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
		})
		_ = json.NewEncoder(w).Encode(meshsigner.Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	client := meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
	origin, other := uuid.New(), uuid.New()
	row := func(id uuid.UUID, version int64, grants ...docs.Grant) db.MeshOwnerViewRow {
		t.Helper()
		key := make([]byte, 32)
		copy(key, id[:])
		b := docs.Enrollment{KeyID: policy.KeyIDFor(key), Owner: "owner", Kind: "PERSONAL", Name: "test"}
		doc := docs.Policy{Type: docs.PolicyType, Machine: id.String(), Version: uint64(version), Enrollment: &b, Salt: policy.HashBase64URL(key), Grants: grants}
		raw, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		e, err := policy.NewEnvelope(raw, policy.Signature{Type: policy.KeyTypeEd25519, KeyID: "owner-key"}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return db.MeshOwnerViewRow{ID: id, PublicKey: key, Envelope: e, Genesis: []byte("genesis"), Version: version, HostNumber: 258}
	}
	gw := docs.DefaultGrant("app", docs.Grantee{Type: "gateway"}, docs.Ports{All: true}, now.Add(-time.Hour))
	terminal := docs.DefaultGrant("terminal", docs.Grantee{Type: "web-terminal"}, docs.Ports{All: true}, now.Add(-time.Hour))
	expired := gw
	until := policy.NewTimestamp(now)
	expired.ExpiresAt = &until
	viewOnly := terminal
	viewOnly.Ports = docs.Ports{Ranges: []docs.Range{}}
	rows := []db.MeshOwnerViewRow{row(origin, 1, gw), row(origin, 2, expired, viewOnly), row(other, 1, terminal)}
	if len(meshEdges(t.Context(), client, origin, rows, nil)) != 0 || calls.Load() != 0 {
		t.Fatal("included a withdrawn, expired, view-only or sibling grant")
	}
	// Rules signed by a revoked key open no edge.
	signed := row(origin, 1, gw, terminal)
	signed.Kind = "PERSONAL"
	env, err := policy.DecodeEnvelope(signed.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	signer := []byte("owner")
	env.Signatures[0].KeyID = policy.KeyIDFor(signer)
	if signed.Envelope, err = env.Canonical(); err != nil {
		t.Fatal(err)
	}
	keys := []db.UserDeviceKey{{Kind: "CLI", PublicKey: signer, RevokedAt: pgtype.Timestamptz{Valid: true}}}
	if len(meshEdges(t.Context(), client, origin, []db.MeshOwnerViewRow{signed}, keys)) != 0 || calls.Load() != 0 {
		t.Fatal("edge under a revoked signer")
	}
	keys[0].RevokedAt.Valid = false
	if len(meshEdges(t.Context(), client, origin, []db.MeshOwnerViewRow{signed}, keys)) != 1 {
		t.Fatal("no edge under a live signer")
	}
	client = meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
	calls.Store(0)
	rows = []db.MeshOwnerViewRow{row(origin, 1, gw, terminal)}
	edges := meshEdges(t.Context(), client, origin, rows, nil)
	raw, err := marshalMeshView(origin, rows, nil, edges)
	var view controlv1.MeshView
	if err != nil || proto.Unmarshal(raw, &view) != nil || calls.Load() != 2 || len(view.Machines) != 1 || len(view.Edges) != 1 || view.Edges[0].Kind != "web-terminal" || len(view.Edges[0].SignerProof) == 0 {
		t.Fatal("unavailable gateway disrupted terminal or owner history")
	}
}
