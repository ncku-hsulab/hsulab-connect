package internalfeed_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestMeshOwnerScope(t *testing.T) {
	st := storetest.Open(t)
	h := internalfeed.Handler(st, nil)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	origin := storetest.SeedMachine(t, st, "origin")
	sibling := storetest.SeedMachine(t, st, "sibling")
	other := storetest.SeedMachine(t, st, "other")
	disabled := storetest.SeedMachine(t, st, "disabled")
	unsigned := storetest.SeedMachine(t, st, "unsigned")
	owner := uuid.New()
	exec("UPDATE machines SET owner_user_id=$1 WHERE id IN ($2,$3,$4,$5)", owner, origin, sibling, disabled, unsigned)
	exec("UPDATE machines SET disabled_at=now() WHERE id=$1", disabled)
	for i, id := range []uuid.UUID{origin, sibling, other, disabled, unsigned} {
		exec("INSERT INTO mesh_leases(host_number,machine_id) VALUES ($1,$2)", 300+i, id)
		exec(`INSERT INTO machine_policy_versions(machine_id,version,head_hash,signer_key_id,uploaded_by_user_id,envelope,issued_at)
		VALUES ($1,1,'head','sha256:'||repeat('0',64),$2,'genesis',now())`, id, owner)
		if id != unsigned {
			exec(`INSERT INTO mesh_policies(machine_id,version,head_hash,envelope,uploaded_by_user_id)
			VALUES ($1,2,'second','two',$2),($1,1,'first','one',$2)`, id, owner)
		}
	}
	read := func(id uuid.UUID) map[string]bool {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/mesh-view?machine="+id.String(), nil))
		view := &controlv1.MeshView{}
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || proto.Unmarshal(w.Body.Bytes(), view) != nil {
			t.Fatalf("invalid mesh response, status %d", w.Code)
		}
		got := map[string]bool{}
		for _, m := range view.GetMachines() {
			if got[m.GetMachineId()] || len(m.GetPublicKey()) != 32 || string(m.GetGenesisPolicy()) != "genesis" || len(m.GetPolicies()) != 2 || string(m.GetPolicies()[0]) != "one" || string(m.GetPolicies()[1]) != "two" {
				t.Fatal("invalid machine history")
			}
			if want := map[string]string{origin.String(): "10.77.1.44", sibling.String(): "10.77.1.45", other.String(): "10.77.1.46"}[m.GetMachineId()]; m.GetAddress() != want {
				t.Fatalf("address %q, want %q", m.GetAddress(), want)
			}
			got[m.GetMachineId()] = true
		}
		return got
	}
	if got := read(origin); len(got) != 2 || !got[origin.String()] || !got[sibling.String()] {
		t.Fatal("incorrect owner scope")
	}
	if len(read(unsigned)) != 0 || len(read(disabled)) != 0 {
		t.Fatal("unsigned or disabled origin received directory")
	}
	exec("UPDATE machines SET owner_user_id=(SELECT owner_user_id FROM machines WHERE id=$1) WHERE id=$2", other, sibling)
	if len(read(sibling)) != 0 || read(other)[sibling.String()] || read(origin)[sibling.String()] {
		t.Fatal("previous owner history exposed after handover")
	}
	exec("DELETE FROM mesh_policies WHERE machine_id=$1", origin)
	if len(read(origin)) != 0 {
		t.Fatal("withdrawn origin still received a view")
	}
}
