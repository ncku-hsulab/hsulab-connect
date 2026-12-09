package pending_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestTransitionsAreCounted: each step of the one state machine is counted by kind once it happened.
func TestTransitionsAreCounted(t *testing.T) {
	st := storetest.Open(t)
	q := st.Queries()
	ctx := t.Context()
	now := time.Now()
	value := func(transition string) uint64 {
		return apimetrics.PendingDecisions.Value(pending.KindSigningRequest, transition)
	}
	created, approved, expired := value("created"), value("approved"), value("expired")
	newRow := func(expires time.Time) uuid.UUID {
		t.Helper()
		row, err := pending.Create(ctx, q, pending.New{
			Kind: pending.KindSigningRequest, UserID: uuid.New(), Body: map[string]any{"documentKind": "policy"},
			Now: now, ExpiresAt: expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		return row.ID
	}
	id := newRow(now.Add(time.Hour))
	newRow(now.Add(-time.Minute))
	if _, err := pending.Decide(ctx, q, pending.KindSigningRequest, id, pending.StatusApproved, uuid.New(), nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Decide(ctx, q, pending.KindSigningRequest, id, pending.StatusApproved, uuid.New(), nil, now); err == nil {
		t.Fatal("a second decision was accepted")
	}
	if _, err := pending.Expire(ctx, q, now); err != nil {
		t.Fatal(err)
	}
	if value("created")-created != 2 || value("approved")-approved != 1 || value("expired")-expired != 1 {
		t.Fatalf("created %d, approved %d, expired %d", value("created")-created, value("approved")-approved, value("expired")-expired)
	}
}
