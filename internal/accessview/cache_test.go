package accessview_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestCacheFollowsInputs: a view is computed on read, served from the cache while its inputs are unchanged, and computed
// again after a change to an input appends an access_view hint (PROTOCOL.md 12.17). A column no view reads appends none.
func TestCacheFollowsInputs(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	machine := storetest.SeedMachine(t, st, "gpu1")
	if _, err := st.Pool().Exec(ctx, `INSERT INTO machine_services (machine_id, name, protocol, port) VALUES ($1, 'web', 'TCP', 8000)`, machine); err != nil {
		t.Fatal(err)
	}
	grantee := uuid.New()
	c := &accessview.Cache{}

	views := func() accessview.View {
		t.Helper()
		v, err := c.Views(ctx, st, []uuid.UUID{grantee})
		if err != nil || len(v) != 1 || v[0].OwnerUserID != grantee.String() {
			t.Fatalf("views %v: %v", v, err)
		}
		return v[0]
	}
	hints := func() int64 {
		t.Helper()
		var n int64
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM feed_items WHERE kind = 'access_view'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := views()
	if string(first.Entries) != "[]" {
		t.Fatalf("entries before the grant %s", first.Entries)
	}

	// A column no view reads appends no hint, and the cached view is served with the same version.
	before := hints()
	if _, err := st.Pool().Exec(ctx, `UPDATE machines SET online = true, last_online_at = now() WHERE id = $1`, machine); err != nil {
		t.Fatal(err)
	}
	if hints() != before {
		t.Fatal("a presence update appended an access_view hint")
	}
	if v := views(); v.Version != first.Version {
		t.Fatalf("version %d, want %d", v.Version, first.Version)
	}

	// A grant appends one hint per transaction, however many rows it writes, and the view is computed again.
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	grant := uuid.New()
	for _, id := range []uuid.UUID{grant, uuid.New()} {
		if _, err := tx.Exec(ctx,
			`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version) VALUES ($1, $2, $3, ARRAY['FORWARD'], 1)`,
			id, machine, grantee); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if n := hints(); n != before+1 {
		t.Fatalf("hints %d, want %d", n, before+1)
	}
	second := views()
	if second.Version <= first.Version {
		t.Fatalf("version %d did not grow past %d", second.Version, first.Version)
	}
	var entries []accessview.Entry
	if err := json.Unmarshal(second.Entries, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 || entries[0].MachineID != machine.String() {
		t.Fatalf("entries after the grant %s", second.Entries)
	}

	// A revoked grant leaves the view.
	if _, err := st.Pool().Exec(ctx, `UPDATE machine_grants SET revoked_at = now(), revoked_by_id = gen_random_uuid() WHERE machine_id = $1`, machine); err != nil {
		t.Fatal(err)
	}
	if third := views(); third.Version <= second.Version || string(third.Entries) != "[]" {
		t.Fatalf("after revocation: version %d entries %s", third.Version, third.Entries)
	}
}
