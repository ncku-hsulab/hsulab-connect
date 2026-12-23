package retention_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/retention"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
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
	if n := count(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'policy'"); n != 1 {
		t.Fatalf("feed rows %d, want 1", n)
	}
	// The newest access_view hint is the AccessView inputs version and stays, however old (PROTOCOL.md 12.17).
	if _, err := st.Pool().Exec(ctx, `UPDATE feed_items SET created_at = now() - interval '40 days' WHERE kind = 'access_view'`); err != nil {
		t.Fatal(err)
	}
	if err := job.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_view'"); n != 1 {
		t.Fatalf("access_view hints %d, want the newest kept", n)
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
		`INSERT INTO pending_decisions (kind, machine_id, user_id, body, created_at, expires_at)
		 VALUES ('access_request', $1, $2, jsonb_build_object('deviceKeyId', $3::uuid, 'permissions', '["VIEW"]'::jsonb, 'reason', 'why'),
		         now() - interval '1 hour', now() - interval '1 minute') RETURNING id`,
		machine, requester, keyID).Scan(&reqID); err != nil {
		t.Fatal(err)
	}
	job := retention.New(st, slog.Default(), nil)
	if err := job.ExpireRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM pending_decisions WHERE id = $1 AND status = 'EXPIRED'", reqID); n != 1 {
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
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE channel = 'notify'"); n != 3 {
		t.Fatalf("outbox rows %d, want 3", n)
	}
}

// TestSweepCapsSessionsPerMachine: a machine keeps only its newest SessionsPerMachine activity
// rows; other machines are untouched, and the kind filter pages within one kind.
func TestSweepCapsSessionsPerMachine(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	busy := storetest.SeedMachine(t, st, "busy")
	quiet := storetest.SeedMachine(t, st, "quiet")
	over := retention.SessionsPerMachine + 3
	// Row i started i minutes ago; every third row is SSH, the rest ROUTE.
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO machine_sessions (id, machine_id, kind, started_at)
		 SELECT gen_random_uuid(), $1, CASE WHEN i % 3 = 0 THEN 'SSH' ELSE 'ROUTE' END,
		        now() - make_interval(mins => i)
		 FROM generate_series(1, $2::int) AS i`, busy, over); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx,
		`INSERT INTO machine_sessions (id, machine_id, kind, started_at)
		 SELECT gen_random_uuid(), $1, 'SSH', now() - make_interval(mins => i) FROM generate_series(1, 2) AS i`,
		quiet); err != nil {
		t.Fatal(err)
	}
	job := retention.New(st, slog.Default(), nil)
	if err := job.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM machine_sessions WHERE machine_id = $1", busy); n != retention.SessionsPerMachine {
		t.Fatalf("busy machine rows %d, want %d", n, retention.SessionsPerMachine)
	}
	// The three oldest (i = over-2 … over) are the ones removed.
	if n := count(t, st,
		"SELECT count(*) FROM machine_sessions WHERE machine_id = $1 AND started_at < now() - make_interval(mins => $2::int)",
		busy, retention.SessionsPerMachine+1); n != 0 {
		t.Fatalf("old rows kept: %d", n)
	}
	if n := count(t, st, "SELECT count(*) FROM machine_sessions WHERE machine_id = $1", quiet); n != 2 {
		t.Fatalf("quiet machine rows %d, want 2", n)
	}
	rows, err := st.Queries().ListMachineSessions(ctx, db.ListMachineSessionsParams{MachineID: busy, Kind: "SSH", MaxRows: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 10 {
		t.Fatalf("SSH page %d rows, want 10", len(rows))
	}
	for _, row := range rows {
		if row.Kind != "SSH" {
			t.Fatalf("kind filter let %s through", row.Kind)
		}
	}
}

// TestExtendedGrantEndsQuietly: a grant whose extension lasts longer is not the end of the person's access, so neither
// its last hour nor its end is notified (PROTOCOL.md 12.29).
func TestExtendedGrantEndsQuietly(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	user := uuid.New()
	var key uuid.UUID
	if err := st.Pool().QueryRow(ctx,
		`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq)
		 VALUES ($1, 'CLI', $2, 'k', 0) RETURNING id`, user, make([]byte, 32)).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for name, left := range map[string]string{"ending": "30 minutes", "ended": "-1 minute"} {
		machine := storetest.SeedMachine(t, st, name)
		if _, err := st.Pool().Exec(ctx,
			`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, device_key_id, expires_at, created_at, policy_version)
			 VALUES (gen_random_uuid(), $1, $2, '{FORWARD}', NULL, now() + $4::interval, now() - interval '2 hours', 1),
			        (gen_random_uuid(), $1, $2, '{FORWARD}', $3, now() + interval '1 day', now() - interval '1 hour', 2)`,
			machine, user, key, left); err != nil {
			t.Fatal(err)
		}
	}
	if err := retention.New(st, slog.Default(), nil).NotifyGrantLifecycle(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, "SELECT count(*) FROM bridge_outbox WHERE channel = 'notify'"); n != 0 {
		t.Fatalf("notices %d, want none while the extension is live", n)
	}
}
