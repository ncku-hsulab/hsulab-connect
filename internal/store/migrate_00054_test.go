package store_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMigration00054NamesTheMember: every key change in force gets the member whose key it revoked, also when two members
// revoked the same key, and a grant gets the member who signed it.
func TestMigration00054NamesTheMember(t *testing.T) {
	st, finish := storetest.OpenAt(t, 53)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	a, b := uuid.New(), uuid.New()
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	seq := 0
	change := func(kind, keyID string, envelope []byte, when time.Time) uuid.UUID {
		t.Helper()
		seq++
		id := uuid.New()
		exec(`INSERT INTO access_changes (id, feed_seq, kind, key_id, reason, chain_seq, head_hash, envelope, server_time)
		      VALUES ($1, $2, $3, $4, 'directory', 1, 'h', $5, $6)`, id, seq, kind, keyID, envelope, when.Truncate(time.Second))
		return id
	}
	// revoke stores a revoked chain key of a member and the change it made.
	revoke := func(user uuid.UUID, pub byte, envelope []byte, when time.Time) uuid.UUID {
		t.Helper()
		key := make([]byte, 32)
		key[0] = pub
		exec(`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, link_envelope, chain_generation, revoked_at, revoked_at_chain_seq, revocation_envelope)
		      VALUES ($1, 'CLI', $2, 'k', 0, '{}', $3, $4, 1, $5)`, user, key, int(pub), when, envelope)
		return change("device_key", policy.KeyIDFor(key), envelope, when)
	}
	want := map[uuid.UUID]uuid.UUID{
		// One computer in two accounts, revoked in both: the later account first, so the order of the rows does not help.
		revoke(b, 1, nil, at.Add(300*time.Millisecond)):                    b,
		revoke(a, 1, nil, at.Add(time.Hour)):                               a,
		revoke(b, 2, []byte(`{"payload":"Yg","signatures":[]}`), at):       b,
		revoke(a, 2, []byte(`{"payload":"YQ","signatures":[]}`), at):       a,
		change("session_key", policy.KeyIDFor([]byte("browser")), nil, at): a,
	}
	exec(`INSERT INTO session_keys (user_id, key_id, public_key, label, sid, passkey_key_id, delegation, issued_at, expires_at, revoked_at, revoke_reason)
	      VALUES ($1, $2, $3, 'browser', 'sid', $2, '{}', $4, $5, $4, 'user')`, a, policy.KeyIDFor([]byte("browser")), make([]byte, 65), at, at.Add(time.Hour))
	expired := change("session_key", policy.KeyIDFor([]byte("expired")), nil, at)

	// b uploaded every version. The member who has the key signed it; a key of both is the uploader's.
	machine, version := storetest.SeedMachine(t, st, "desk"), 0
	grantBy := func(keyID string) uuid.UUID {
		t.Helper()
		version++
		id := uuid.New()
		exec(`INSERT INTO machine_policy_versions (machine_id, version, head_hash, signer_key_id, uploaded_by_user_id, envelope, issued_at)
		      VALUES ($1, $2, 'h', $3, $4, '{}', $5)`, machine, version, keyID, b, at)
		exec(`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version, introduced_by_key_id)
		      VALUES ($1, $2, $3, '{VIEW}', $4, $5)`, id, machine, uuid.New(), version, keyID)
		return id
	}
	chainKey := func(user uuid.UUID, kind string, pub byte) string {
		t.Helper()
		key := make([]byte, 32)
		key[0] = pub
		exec(`INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, link_envelope, chain_generation)
		      VALUES ($1, $2, $3, 'k', 0, '{}', $4)`, user, kind, key, int(pub))
		return policy.KeyIDFor(key)
	}
	shared := chainKey(a, "CLI", 11)
	chainKey(b, "CLI", 11)
	signers := map[uuid.UUID]uuid.UUID{
		grantBy(chainKey(a, "CLI", 10)):             a,
		grantBy(policy.KeyIDFor([]byte("browser"))): a,
		grantBy(shared):                             b,
		grantBy(chainKey(a, "MACHINE", 12)):         b,
		grantBy(policy.KeyIDFor([]byte("unknown"))): b,
	}
	finish()

	for id, user := range want {
		var got uuid.UUID
		if err := st.Pool().QueryRow(t.Context(), "SELECT user_id FROM access_changes WHERE id = $1", id).Scan(&got); err != nil || got != user {
			t.Fatalf("change %s names %s (%v), want %s", id, got, err, user)
		}
	}
	var left int
	if err := st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM access_changes WHERE id = $1", expired).Scan(&left); err != nil || left != 0 {
		t.Fatalf("the change of a browser key that is gone: %d rows, %v", left, err)
	}
	for grant, user := range signers {
		var got uuid.UUID
		if err := st.Pool().QueryRow(t.Context(), "SELECT introduced_by_user_id FROM machine_grants WHERE id = $1", grant).Scan(&got); err != nil || got != user {
			t.Fatalf("grant %s names %s (%v), want %s", grant, got, err, user)
		}
	}
}
