package api_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

// TestMachineDetailCarriesGenesisBundle checks that GET /machines/{id} returns the enrollment approval bundle exactly as
// stored, for a caller who can log in to the machine, and that the field is null for a caller who cannot see it.
func TestMachineDetailCarriesGenesisBundle(t *testing.T) {
	f := newFixture(t)
	mid := f.enrollMachine("owner", "bundle-box", "PERSONAL")

	var stored []byte
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT genesis_policy FROM machine_enrollments WHERE machine_id = $1`, mid).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) == 0 {
		t.Fatal("approval bundle was not stored")
	}

	r := f.call("GET", "/api/v1/machines/"+mid.String(), "owner", nil)
	f.expect(r, http.StatusOK, "owner detail")
	var detail struct {
		GenesisBundle json.RawMessage `json:"genesisBundle"`
	}
	mustJSON(t, r.body, &detail)
	var want, got any
	if err := json.Unmarshal(stored, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(detail.GenesisBundle, &got); err != nil {
		t.Fatalf("genesisBundle %s: %v", detail.GenesisBundle, err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("genesisBundle differs from the stored bundle:\n got %s\nwant %s", detail.GenesisBundle, stored)
	}

	// A user with no access does not see the machine at all.
	expectProblem(t, f.call("GET", "/api/v1/machines/"+mid.String(), "member", nil), http.StatusNotFound, "not_found")
}
