package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMigration00040Backfill checks the one-time copy of the reductions in force into access_changes (owner approved,
// 2026-12-09): the relay replays them from the snapshot after the cut-over, and the old feed items are gone.
func TestMigration00040Backfill(t *testing.T) {
	st, finish := storetest.OpenAt(t, 39)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	machineID := storetest.SeedMachine(t, st, "m1")
	userID, disabledID, activeID := uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// A policy reduction still in force and one already cleared, each with its own feed seq.
	var redSeq, clearedSeq int64
	if err := st.Pool().QueryRow(ctx, `INSERT INTO feed_items (kind, machine_id, payload) VALUES ('reduction', $1, '{}') RETURNING seq`, machineID).Scan(&redSeq); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `INSERT INTO feed_items (kind, machine_id, payload) VALUES ('reduction', $1, '{}') RETURNING seq`, machineID).Scan(&clearedSeq); err != nil {
		t.Fatal(err)
	}
	redID, clearedID, actor := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO machine_reductions (id, machine_id, kind, target, actor_user_id, server_time, feed_seq)
	      VALUES ($1, $2, 'remove_service', 'jupyter', $3, $4, $5)`, redID, machineID, actor, at, redSeq)
	exec(`INSERT INTO machine_reductions (id, machine_id, kind, target, actor_user_id, server_time, feed_seq, cleared_at)
	      VALUES ($1, $2, 'disable_ssh', '', $3, $4, $5, $6)`, clearedID, machineID, actor, at, clearedSeq, at.Add(time.Hour))

	// A chain: root (0), a device key (1) revoked with a signed document at length 2, and a key (2) revoked without one.
	link := func(n int) []byte {
		env, err := json.Marshal(map[string]any{"payload": policy.EncodeBase64URL([]byte(`{"link":` + string(rune('0'+n)) + `}`)), "signatures": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	pub := func(n byte) []byte {
		b := make([]byte, 32)
		b[0] = n
		return b
	}
	rootID, k1, k2 := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, link_envelope)
	      VALUES ($1, $2, 'CLI', $3, 'root', 0, $4)`, rootID, userID, pub(1), link(0))
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, signed_by_id, signature, link_envelope,
	      revoked_at, revoked_at_chain_seq, revocation_envelope)
	      VALUES ($1, $2, 'CLI', $3, 'k1', 1, $4, '\x00', $5, $6, 2, '{"payload":"e30","signatures":[]}')`,
		k1, userID, pub(2), rootID, link(1), at)
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, signed_by_id, signature, link_envelope,
	      revoked_at, revoked_at_chain_seq, revocation_unsigned_reason)
	      VALUES ($1, $2, 'CLI', $3, 'k2', 2, $4, '\x00', $5, $6, 3, 'reset')`,
		k2, userID, pub(3), rootID, link(2), at.Add(time.Minute))
	// Two revocations without a chain head to copy: a legacy one with no position, and one whose position has no link
	// before it. They are kept (no position, no head), not lost with their feed items.
	k3, k4 := uuid.New(), uuid.New()
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, signed_by_id, signature, link_envelope,
	      revoked_at, revocation_unsigned_reason)
	      VALUES ($1, $2, 'CLI', $3, 'k3', 3, $4, '\x00', $5, $6, 'legacy')`,
		k3, userID, pub(4), rootID, link(3), at.Add(2*time.Minute))
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, signed_by_id, signature, link_envelope,
	      revoked_at, revoked_at_chain_seq, revocation_unsigned_reason)
	      VALUES ($1, $2, 'CLI', $3, 'k4', 4, $4, '\x00', $5, $6, 9, 'directory')`,
		k4, userID, pub(5), rootID, link(4), at.Add(3*time.Minute))

	// A revoked grant, a disabled user and an active one.
	grantID := uuid.New()
	exec(`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version, revoked_at, revoked_by_id)
	      VALUES ($1, $2, $3, ARRAY['SSH'], 1, $4, $5)`, grantID, machineID, userID, at, actor)
	exec(`INSERT INTO directory_users (id, username, status) VALUES ($1, 'gone', 'DISABLED'), ($2, 'here', 'ACTIVE')`, disabledID, activeID)

	// A revoked session key that has not expired, and its revocation feed item; and one that has expired.
	liveKey, deadKey := "sha256:"+hex.EncodeToString(make([]byte, 32)), "sha256:"+hex.EncodeToString(append(make([]byte, 31), 1))
	exec(`INSERT INTO session_keys (user_id, key_id, public_key, label, sid, passkey_key_id, delegation, issued_at, expires_at, revoked_at, revoke_reason)
	      VALUES ($1, $2, $3, 'b', 's', $2, '\x00', now() - interval '1 hour', now() + interval '1 day', now(), 'user'),
	             ($1, $4, $3, 'b', 's', $2, '\x00', now() - interval '3 days', now() - interval '1 day', now() - interval '2 days', 'user')`,
		userID, liveKey, make([]byte, 65), deadKey)
	var sessionSeq int64
	if err := st.Pool().QueryRow(ctx, `INSERT INTO feed_items (kind, payload) VALUES ('revocation', $1) RETURNING seq`,
		`{"revocationKind":"device_key","keyId":"`+liveKey+`","revokedAtChainSeq":2,"revokedAtHeadHash":"hh","lost":false}`).Scan(&sessionSeq); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO feed_items (kind, payload) VALUES ('revocation', $1)`,
		`{"revocationKind":"device_key","keyId":"`+deadKey+`","revokedAtChainSeq":2,"revokedAtHeadHash":"hh","lost":false}`)
	var maxBefore int64
	if err := st.Pool().QueryRow(ctx, `SELECT max(seq) FROM feed_items`).Scan(&maxBefore); err != nil {
		t.Fatal(err)
	}

	finish()

	type row struct {
		id                   uuid.UUID
		seq                  int64
		kind                 string
		machine, user, grant uuid.NullUUID
		key, head            *string
		reason, target       string
		chainSeq             *int32
		envelope             []byte
		cleared              bool
	}
	rows, err := st.Pool().Query(ctx, `SELECT id, feed_seq, kind, machine_id, user_id, grant_id, key_id, head_hash, reason, target,
	    chain_seq, envelope, cleared_at IS NOT NULL FROM access_changes ORDER BY feed_seq`)
	if err != nil {
		t.Fatal(err)
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.seq, &r.kind, &r.machine, &r.user, &r.grant, &r.key, &r.head, &r.reason, &r.target,
			&r.chainSeq, &r.envelope, &r.cleared); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	byKind := map[string][]row{}
	seqs := map[int64]bool{}
	for _, r := range got {
		byKind[r.kind] = append(byKind[r.kind], r)
		if seqs[r.seq] {
			t.Fatalf("feed seq %d used twice", r.seq)
		}
		seqs[r.seq] = true
	}
	if len(got) != 9 {
		t.Fatalf("got %d access changes, want 9: %+v", len(got), byKind)
	}

	// Reductions keep their ID, feed seq and cleared state.
	reds := slices.Concat(byKind["remove_service"], byKind["disable_ssh"])
	for _, r := range reds {
		switch r.id {
		case redID:
			if r.seq != redSeq || r.cleared || r.target != "jupyter" || r.machine.UUID != machineID {
				t.Fatalf("reduction in force copied wrong: %+v", r)
			}
		case clearedID:
			if r.seq != clearedSeq || !r.cleared {
				t.Fatalf("cleared reduction copied wrong: %+v", r)
			}
		default:
			t.Fatalf("unexpected reduction %+v", r)
		}
	}

	// Device keys: the key ID, the position, and the head at it (the hash of the link before the position).
	keyID := func(p []byte) string { s := sha256.Sum256(p); return "sha256:" + hex.EncodeToString(s[:]) }
	head := func(n int) string {
		env, err := policy.DecodeEnvelope(link(n))
		if err != nil {
			t.Fatal(err)
		}
		h, err := policy.LinkHeadHash(env)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	dk := byKind["device_key"]
	if len(dk) != 4 {
		t.Fatalf("device key changes: %+v", dk)
	}
	if *dk[0].key != keyID(pub(2)) || *dk[0].chainSeq != 2 || *dk[0].head != head(1) || len(dk[0].envelope) == 0 || dk[0].reason != "" {
		t.Fatalf("signed device key change: %+v head %s want %s", dk[0], *dk[0].head, head(1))
	}
	if *dk[1].key != keyID(pub(3)) || *dk[1].chainSeq != 3 || *dk[1].head != head(2) || dk[1].envelope != nil || dk[1].reason != "reset" {
		t.Fatalf("unsigned device key change: %+v", dk[1])
	}
	// In feed order, which is the order the keys were revoked.
	if *dk[2].key != keyID(pub(4)) || dk[2].chainSeq != nil || dk[2].head != nil || dk[2].reason != "legacy" {
		t.Fatalf("legacy device key change: %+v", dk[2])
	}
	if *dk[3].key != keyID(pub(5)) || *dk[3].chainSeq != 9 || dk[3].head != nil || dk[3].reason != "directory" {
		t.Fatalf("device key change without a link at its position: %+v", dk[3])
	}
	for _, r := range dk {
		if r.seq <= maxBefore {
			t.Fatalf("a copied change without a feed item took an old seq %d (max %d)", r.seq, maxBefore)
		}
	}

	if g := byKind["grant_revoked"]; len(g) != 1 || g[0].grant.UUID != grantID || g[0].machine.UUID != machineID {
		t.Fatalf("grant changes: %+v", g)
	}
	if u := byKind["user_disabled"]; len(u) != 1 || u[0].user.UUID != disabledID {
		t.Fatalf("user changes: %+v", u)
	}
	if s := byKind["session_key"]; len(s) != 1 || *s[0].key != liveKey || s[0].seq != sessionSeq || *s[0].chainSeq != 2 || *s[0].head != "hh" {
		t.Fatalf("session key changes: %+v", s)
	}

	var old int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM feed_items WHERE kind IN ('revocation', 'reduction')`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 0 {
		t.Fatalf("%d old feed items left", old)
	}
	// A new feed item never reuses a copied change's seq.
	var next int64
	if err := st.Pool().QueryRow(ctx, `INSERT INTO feed_items (kind, payload) VALUES ('command', '{}') RETURNING seq`).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if seqs[next] {
		t.Fatalf("new feed item took a copied change's seq %d", next)
	}
}
