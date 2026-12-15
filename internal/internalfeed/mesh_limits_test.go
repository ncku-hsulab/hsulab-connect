package internalfeed

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestMeshViewBounds(t *testing.T) {
	id := uuid.New()
	base := db.MeshOwnerViewRow{ID: id, Version: 1, PublicKey: make([]byte, 32), Genesis: []byte("genesis"), Envelope: []byte("first"), HostNumber: 258}
	if _, err := marshalMeshView(uuid.New(), []db.MeshOwnerViewRow{base}, nil, nil); err == nil {
		t.Fatal("missing recipient accepted")
	}
	if _, err := marshalMeshView(id, []db.MeshOwnerViewRow{base, base}, nil, nil); err == nil {
		t.Fatal("duplicate version accepted")
	}
	// Reuse one backing block. Raw field bytes fit but the protobuf tags and
	// enclosing message must also fit the same frame.
	base.Envelope = make([]byte, 1<<20)
	rows := make([]db.MeshOwnerViewRow, 16)
	for i := range rows {
		rows[i] = base
		rows[i].Version = int64(i + 1)
	}
	rows[15].Envelope = base.Envelope[:len(base.Envelope)-80]
	if _, err := marshalMeshView(id, rows, nil, nil); err == nil {
		t.Fatal("oversize control frame accepted")
	}
	h := Handler(nil, nil)
	for _, q := range []string{"", "machine=bad", "machine=" + id.String() + "&owner=" + id.String(), "machine=" + id.String() + "&machine=" + id.String()} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/mesh-view?"+q, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatal("accepted ambiguous recipient")
		}
	}
}

func TestMeshLabHistoryRequiresEveryReceipt(t *testing.T) {
	id := uuid.New()
	first := db.MeshOwnerViewRow{ID: id, Kind: "LAB", Version: 1, PublicKey: make([]byte, 32), Genesis: []byte("genesis"), Envelope: []byte("first"), HeadHash: "one", HostNumber: 258}
	second := first
	second.Version, second.HeadHash, second.Envelope = 2, "two", []byte("second")
	rows := []db.MeshOwnerViewRow{first, second}
	if _, err := marshalMeshView(id, rows, nil, nil); err == nil {
		t.Fatal("missing proof service")
	}
	if _, err := encodeMeshView(id, rows, meshDiscovery{}, nil, func(r db.MeshOwnerViewRow) ([]byte, error) {
		if r.Version == 1 {
			return nil, nil
		}
		return []byte(r.HeadHash), nil
	}); err == nil {
		t.Fatal("incomplete history accepted")
	}
	raw, err := encodeMeshView(id, rows, meshDiscovery{}, nil, func(r db.MeshOwnerViewRow) ([]byte, error) { return []byte(r.HeadHash), nil })
	var view controlv1.MeshView
	if err != nil || proto.Unmarshal(raw, &view) != nil || len(view.Machines) != 1 {
		t.Fatal("invalid LAB view", err)
	}
	receipts := view.Machines[0].Approvals
	if len(receipts) != 2 || string(receipts[0]) != "one" || string(receipts[1]) != "two" {
		t.Fatal("history reordered")
	}
}
