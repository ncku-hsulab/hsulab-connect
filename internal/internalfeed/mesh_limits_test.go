package internalfeed

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestMeshViewBounds(t *testing.T) {
	id := uuid.New()
	base := db.MeshOwnerViewRow{ID: id, Version: 1, PublicKey: make([]byte, 32), Genesis: []byte("genesis"), Envelope: []byte("first")}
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
