package adminroster_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRevocationWakesPortalSender: a device-key revocation wakes the roster sender at once (the trigger on
// user_device_keys), so Portal learns the revocation's roster position without waiting for the resync. A carried-over
// row is not a revocation and is excluded by the trigger condition.
func TestRevocationWakesPortalSender(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	// The notifications reach readers through the store's listener, as in the running service.
	go st.Listen(ctx, quiet)
	time.Sleep(200 * time.Millisecond)
	user := uuid.New()
	if _, err := st.Pool().Exec(ctx, "INSERT INTO directory_users (id, username, status) VALUES ($1, 'wake', 'ACTIVE')", user); err != nil {
		t.Fatal(err)
	}
	key := uuid.New()
	insert := func(id uuid.UUID, pub byte, gen int) {
		if _, err := st.Pool().Exec(ctx,
			"INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, link_envelope, chain_generation) VALUES ($1, $2, 'CLI', $3, 'laptop', 0, '{}', $4)",
			id, user, []byte{pub}, gen); err != nil {
			t.Fatal(err)
		}
	}
	insert(key, 1, 1)
	other := uuid.New()
	insert(other, 2, 2)

	// NOTIFY is database-wide and the test databases share one server, so a wake observed here can be another
	// package's notification. The carried-over exclusion is therefore checked on the trigger's WHEN clause itself.
	var def string
	if err := st.Pool().QueryRow(ctx,
		"SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'connect_wake_device_revocation' AND tgrelid = 'user_device_keys'::regclass").Scan(&def); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(def, "carried_over") {
		t.Fatalf("revocation trigger does not exclude carried-over rows: %s", def)
	}

	wake := st.Wake(store.TopicAdminRoster)
	if _, err := st.Pool().Exec(ctx, "UPDATE user_device_keys SET revoked_at = now(), revoked_at_chain_seq = 1, revocation_unsigned_reason = 'directory' WHERE id = $1", key); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
	case <-time.After(3 * time.Second):
		t.Fatal("a device-key revocation did not wake the roster sender")
	}
}
