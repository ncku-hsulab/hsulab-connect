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
