package internalfeed_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestSshdStatusStored checks that an sshd_status report replaces the stored status and that a bad account
// name is skipped without touching it.
func TestSshdStatusStored(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	post := func(body string) int {
		resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/reports", signedBody(t, st, body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	good := fmt.Sprintf(`[{"type":"sshd_status","machineId":%q,"at":"2026-12-06T10:00:00Z","listening":false,"hostKeys":true,`+
		`"accounts":[{"username":"alice","exists":true,"system":false},{"username":"bob","exists":false,"system":false}]}]`, machine)
	if code := post(good); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}
	var raw string
	var at *string
	if err := st.Pool().QueryRow(t.Context(), "SELECT sshd_status::text, to_char(sshd_status_at AT TIME ZONE 'UTC', 'HH24:MI') FROM machines WHERE id = $1", machine).Scan(&raw, &at); err != nil {
		t.Fatal(err)
	}
	want := `{"accounts": [{"exists": true, "system": false, "username": "alice"}, {"exists": false, "system": false, "username": "bob"}], "hostKeys": true, "listening": false}`
	if raw != want || at == nil || *at != "10:00" {
		t.Fatalf("stored %s at %v", raw, at)
	}
	bad := fmt.Sprintf(`[{"type":"sshd_status","machineId":%q,"at":"2026-12-06T10:01:00Z","listening":true,"hostKeys":true,"accounts":[{"username":"Bad Name"}]}]`, machine)
	_ = post(bad) // a bad item is skipped, not stored
	var listening bool
	if err := st.Pool().QueryRow(t.Context(), "SELECT (sshd_status->>'listening')::bool FROM machines WHERE id = $1", machine).Scan(&listening); err != nil {
		t.Fatal(err)
	}
	if listening {
		t.Fatalf("a report with a bad account name replaced the status")
	}
}
