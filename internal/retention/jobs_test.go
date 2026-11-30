package retention_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/retention"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func count(t *testing.T, st *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSweepDeletesOnlyOldRows: 30-day retention for audit and feed rows; recent rows stay.
func TestSweepDeletesOnlyOldRows(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	for _, age := range []string{"31 days", "1 day"} {
		if _, err := st.Pool().Exec(ctx,
			`INSERT INTO audit_events (occurred_at, action) VALUES (now() - $1::interval, 'test')`, age); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx,
			`INSERT INTO feed_items (kind, payload, created_at) VALUES ('policy', '{}', now() - $1::interval)`, age); err != nil {
			t.Fatal(err)
		}
	}
	job := retention.New(st, slog.Default(), nil)
	if err := job.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM audit_events WHERE action = 'test'"); n != 1 {
		t.Fatalf("audit rows %d, want 1", n)
	}
	if n := count(t, st, "SELECT count(*) FROM feed_items"); n != 1 {
		t.Fatalf("feed rows %d, want 1", n)
	}
}

// TestExpireRequestsNotifiesRequester: a pending request past its window becomes EXPIRED and the
// requester gets exactly one decided event.
func TestExpireRequestsNotifiesRequester(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	machine := storetest.SeedMachine(t, st, "gpu2")
	requester := uuid.New()
	var keyID uuid.UUID
	if err := st.Pool().QueryRow(ctx,
		`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq)
		 VALUES ($1, 'CLI', $2, 'k', 0) RETURNING id`, requester, make([]byte, 32)).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	var reqID uuid.UUID
	if err := st.Pool().QueryRow(ctx,
		`INSERT INTO machine_access_requests (machine_id, requester_user_id, device_key_id, permissions, reason, expires_at)
		 VALUES ($1, $2, $3, '{VIEW}', 'why', now() - interval '1 minute') RETURNING id`,
		machine, requester, keyID).Scan(&reqID); err != nil {
		t.Fatal(err)
	}
	job := retention.New(st, slog.Default(), nil)
	if err := job.ExpireRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM machine_access_requests WHERE id = $1 AND status = 'EXPIRED'", reqID); n != 1 {
		t.Fatalf("request not expired")
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE id = $1", "connect.access_decided:"+reqID.String()+":EXPIRED"); n != 1 {
		t.Fatalf("expiry notification missing")
	}
	_ = time.Second
}

// TestGrantLifecycleNotifiesOnceEach: access_expiring one hour before expiry, grant_ended after
// expiry or revocation, one outbox event per grant and kind, and a repeated run adds nothing.
func TestGrantLifecycleNotifiesOnceEach(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	machine := storetest.SeedMachine(t, st, "lab-notice")
	user := uuid.New()
	var soon, ended, revoked uuid.UUID
	for _, row := range []struct {
		dst *uuid.UUID
		sql string
	}{
		{&soon, `INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, expires_at, policy_version)
		         VALUES (gen_random_uuid(), $1, $2, '{VIEW}', now() + interval '30 minutes', 1) RETURNING id`},
		{&ended, `INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, expires_at, policy_version)
		          VALUES (gen_random_uuid(), $1, $2, '{VIEW}', now() - interval '1 minute', 1) RETURNING id`},
		{&revoked, `INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, expires_at, policy_version, revoked_at, revoked_by_id)
		            VALUES (gen_random_uuid(), $1, $2, '{VIEW}', now() + interval '5 hours', 1, now(), $2) RETURNING id`},
	} {
		if err := st.Pool().QueryRow(ctx, row.sql, machine, user).Scan(row.dst); err != nil {
			t.Fatal(err)
		}
	}
	job := retention.New(st, slog.Default(), nil)
	for run := 0; run < 2; run++ {
		if err := job.NotifyGrantLifecycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE id = $1", "connect.access_expiring:"+soon.String()); n != 1 {
		t.Fatalf("expiring notices %d, want 1", n)
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE id = $1", "connect.grant_ended:"+ended.String()); n != 1 {
		t.Fatalf("expired grant_ended %d, want 1", n)
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE id = $1", "connect.grant_ended:"+revoked.String()); n != 1 {
		t.Fatalf("revoked grant_ended %d, want 1", n)
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox"); n != 3 {
		t.Fatalf("outbox rows %d, want 3", n)
	}
}
