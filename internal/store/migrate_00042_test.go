package store_test

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMigration00042VersionsKeepGrowing: after the stored views are dropped, the first view version (a feed seq) is
// above every version handed out before, so a daemon holding an old view takes the new one (PROTOCOL.md 12.17).
func TestMigration00042VersionsKeepGrowing(t *testing.T) {
	st, finish := storetest.OpenAt(t, 41)
	ctx := t.Context()
	if _, err := st.Pool().Exec(ctx, `SELECT setval('access_view_version', 9000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO access_view_state (owner_user_id, version, digest, entries) VALUES (gen_random_uuid(), 9000, repeat('a', 64), '[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO feed_items (kind, payload) VALUES ('access_view', '{"entries": []}')`); err != nil {
		t.Fatal(err)
	}
	finish()

	var hints, oldItems, version int64
	if err := st.Pool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE payload <> '{}'), COALESCE(MAX(seq), 0)
		FROM feed_items WHERE kind = 'access_view'`).Scan(&hints, &oldItems, &version); err != nil {
		t.Fatal(err)
	}
	if hints != 1 || oldItems != 0 {
		t.Fatalf("access_view items %d (old %d), want only the first hint", hints, oldItems)
	}
	if version <= 9000 {
		t.Fatalf("inputs version %d, want above 9000", version)
	}
	var left bool
	if err := st.Pool().QueryRow(ctx,
		`SELECT to_regclass('access_view_state') IS NOT NULL OR to_regclass('access_view_version') IS NOT NULL`).Scan(&left); err != nil || left {
		t.Fatalf("old view relations left: %v %v", left, err)
	}
}
