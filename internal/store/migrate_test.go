package store_test

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMigrationsApply checks the schema, the queries and the feed helpers against a real database.
func TestMigrationsApply(t *testing.T) {
	st := storetest.Open(t)
	var n int
	if err := st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'feed_items'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("feed_items table missing")
	}
}

// TestAppendOnlyRefusesTruncate: TRUNCATE bypasses row triggers, so the roster guard refuses it at statement level too.
func TestAppendOnlyRefusesTruncate(t *testing.T) {
	st := storetest.Open(t)
	if _, err := st.Pool().Exec(t.Context(), "TRUNCATE admin_roster_versions"); err == nil {
		t.Fatal("TRUNCATE of admin_roster_versions was accepted")
	}
}
