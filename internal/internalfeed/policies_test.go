package internalfeed

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestPolicyVersionsAfter: the relay reads the versions a machine missed oldest first, one bounded page at a time, and
// never those of another machine.
func TestPolicyVersionsAfter(t *testing.T) {
	st := storetest.Open(t)
	desk, other := storetest.SeedMachine(t, st, "desk"), storetest.SeedMachine(t, st, "other")
	for _, m := range []uuid.UUID{desk, other} {
		if _, err := st.Pool().Exec(t.Context(), `INSERT INTO machine_policy_versions (machine_id, version, head_hash, signer_key_id, uploaded_by_user_id, envelope, issued_at)
			SELECT $1::uuid, v, 'h', 'sha256:' || repeat('a', 64), $1::uuid, convert_to($1::uuid::text || '/' || v, 'UTF8'), now() FROM generate_series(1, $2) v`, m, policyVersionsBatch+3); err != nil {
			t.Fatal(err)
		}
	}
	read := func(query string) (int, []string) {
		t.Helper()
		w := httptest.NewRecorder()
		Handler(st, slog.Default()).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/policy-versions?"+query, nil))
		var out struct {
			Versions []struct {
				Version  int    `json:"version"`
				Envelope string `json:"envelope"`
			} `json:"versions"`
		}
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		var envelopes []string
		for _, v := range out.Versions {
			envelopes = append(envelopes, v.Envelope)
		}
		return w.Code, envelopes
	}
	_, first := read("machine=" + desk.String() + "&after=1")
	if len(first) != policyVersionsBatch || first[0] != desk.String()+"/2" || first[len(first)-1] != fmt.Sprintf("%s/%d", desk, policyVersionsBatch+1) {
		t.Fatalf("first page of %d: %v", len(first), first)
	}
	if _, last := read(fmt.Sprintf("machine=%s&after=%d", desk, policyVersionsBatch+1)); len(last) != 2 {
		t.Fatalf("last page %v, want 2 versions", last)
	}
	for _, bad := range []string{"machine=x&after=0", "machine=" + desk.String(), "machine=" + desk.String() + "&after=-1"} {
		if code, _ := read(bad); code != http.StatusBadRequest {
			t.Fatalf("%s: %d, want 400", bad, code)
		}
	}
}
