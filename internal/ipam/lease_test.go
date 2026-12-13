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
	for range 4 {
		l := <-results
		if l.IPv4.String() != "10.77.1.0" || l.IPv6.String() != "fd68:7375:6c61::100" {
			t.Errorf("unexpected lease %v", l)
		}
	}
	if _, err := st.Queries().DeleteMachine(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := lease(a); err == nil {
		t.Fatal("removed machine admitted")
	}
	b := storetest.SeedMachine(t, st, "first")
	next, err := lease(b)
	if err != nil || next.IPv4.String() != "10.77.1.1" {
		t.Fatalf("next lease: %v %v", next, err)
	}
}
