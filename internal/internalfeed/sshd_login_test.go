package internalfeed_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestSshdStatusStoresLoginAccounts checks that the login account list is stored only when the daemon reported it,
// and that a list with a name that fails the POSIX rule, or one over the cap, rejects the whole report.
func TestSshdStatusStoresLoginAccounts(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu2")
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
	report := func(at, extra string) string {
		if extra != "" {
			extra = "," + extra
		}
		return fmt.Sprintf(`[{"type":"sshd_status","machineId":%q,"at":%q,"listening":true,"hostKeys":true,`+
			`"accounts":[]%s}]`, machine, at, extra)
	}
	stored := func() string {
		var raw string
		if err := st.Pool().QueryRow(t.Context(), "SELECT sshd_status::text FROM machines WHERE id = $1", machine).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	if code := post(report("2026-12-08T10:00:00Z", `"loginAccounts":["alice","bob"],"loginAccountsReported":true`)); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}
	if raw := stored(); !strings.Contains(raw, `"loginAccounts": ["alice", "bob"]`) || !strings.Contains(raw, `"loginAccountsReported": true`) {
		t.Fatalf("stored %s", raw)
	}

	// An older daemon sends no list: the stored report carries no login accounts (the earlier shape).
	if code := post(report("2026-12-08T10:01:00Z", "")); code != http.StatusNoContent {
		t.Fatalf("older daemon status %d", code)
	}
	if raw := stored(); strings.Contains(raw, "loginAccounts") {
		t.Fatalf("an older daemon must not keep a list: %s", raw)
	}

	// A bad name rejects the report, so the earlier status stays.
	_ = post(report("2026-12-08T10:02:00Z", `"loginAccounts":["Bad Name"],"loginAccountsReported":true`))
	if raw := stored(); strings.Contains(raw, "Bad Name") {
		t.Fatalf("a bad login name was stored: %s", raw)
	}

	// Over the cap rejects the report too.
	names := make([]string, 0, internalfeed.MaxLoginAccounts+1)
	for i := 0; i <= internalfeed.MaxLoginAccounts; i++ {
		names = append(names, fmt.Sprintf("%q", fmt.Sprintf("user%03d", i)))
	}
	over := fmt.Sprintf(`"loginAccounts":[%s],"loginAccountsReported":true`, strings.Join(names, ","))
	_ = post(report("2026-12-08T10:03:00Z", over))
	if raw := stored(); strings.Contains(raw, "user000") {
		t.Fatalf("an over-cap list was stored: %.120s", raw)
	}
}
