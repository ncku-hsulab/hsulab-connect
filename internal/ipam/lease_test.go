package ipam

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestPermanentLease(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	lease := func(id uuid.UUID) (Lease, error) {
		var l Lease
		err := st.InTx(ctx, func(q *db.Queries) error {
			var e error
			l, e = Ensure(ctx, q, id)
			return e
		})
		return l, err
	}
	a := storetest.SeedMachine(t, st, "first")
	results := make(chan Lease, 4)
	for range 4 {
		go func() {
			l, e := lease(a)
			if e != nil {
				t.Error(e)
			}
			results <- l
		}()
	}
	first := <-results
	for range 3 {
		if l := <-results; l != first {
			t.Errorf("lease changed between calls: %v then %v", first, l)
		}
	}
	if _, err := st.Queries().DeleteMachine(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := lease(a); err == nil {
		t.Fatal("removed machine admitted")
	}
	// A retired number stays taken: draw until the allocator would have to reuse it.
	seen := map[Lease]bool{first: true}
	for i := range 40 {
		l, err := lease(storetest.SeedMachine(t, st, "next-"+string(rune('a'+i%26))+string(rune('a'+i/26))))
		if err != nil {
			t.Fatal(err)
		}
		v4, v6 := l.IPv4.As4(), l.IPv6.As16()
		if seen[l] || v4[0] != 10 || v4[1] != 77 || v4[2] == 0 || v4[3] == 0 || v4[3] == 255 || v6[14] != v4[2] || v6[15] != v4[3] {
			t.Fatalf("unexpected lease %v", l)
		}
		seen[l] = true
	}
}

func TestAssignable(t *testing.T) {
	for n, want := range map[int32]bool{0: false, 255: false, 256: false, 257: true, 511: false, 512: false, 513: true, 65278: true, 65279: false, 65534: true, 65535: false, 65536: false} {
		if got := assignable(n); got != want {
			t.Errorf("assignable(%d) = %v", n, got)
		}
		if _, err := FromHost(n); (err == nil) != want {
			t.Errorf("FromHost(%d): %v", n, err)
		}
	}
}

// Migration 00052 moves every live lease to a random number the allocator would also choose.
func TestMigrationRandomizesLeases(t *testing.T) {
	st, finish := storetest.OpenAt(t, 51)
	ctx := t.Context()
	ids := map[string]int32{}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		id := storetest.SeedMachine(t, st, name)
		var n int32
		if err := st.Pool().QueryRow(ctx, "INSERT INTO mesh_leases (machine_id) VALUES ($1) RETURNING host_number", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		ids[id.String()] = n
	}
	finish()
	rows, err := st.Pool().Query(ctx, "SELECT machine_id::text, host_number FROM mesh_leases")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	moved, seen := 0, map[int32]bool{}
	for rows.Next() {
		var id string
		var n int32
		if err = rows.Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		if !assignable(n) || seen[n] {
			t.Fatalf("lease %d after migration", n)
		}
		seen[n] = true
		if ids[id] != n {
			moved++
		}
	}
	if len(seen) != len(ids) || moved < len(ids)-1 {
		t.Fatalf("%d leases, %d moved", len(seen), moved)
	}
}
