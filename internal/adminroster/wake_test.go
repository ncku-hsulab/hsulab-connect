package adminroster_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRevocationWakesPortalSender: a device-key revocation wakes the roster sender at once (the trigger on
// user_device_keys), so Portal learns the revocation's roster position without waiting for the resync. A carried-over
// row is not a revocation and does not wake it.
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

	wake := st.Wake(store.TopicAdminRoster)
	if _, err := st.Pool().Exec(ctx, "UPDATE user_device_keys SET carried_over = true, revoked_at = now(), revoked_at_chain_seq = 1 WHERE id = $1", other); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
		t.Fatal("a carried-over row woke the sender")
	case <-time.After(300 * time.Millisecond):
	}

	if _, err := st.Pool().Exec(ctx, "UPDATE user_device_keys SET revoked_at = now(), revoked_at_chain_seq = 1 WHERE id = $1", key); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
	case <-time.After(3 * time.Second):
		t.Fatal("a device-key revocation did not wake the roster sender")
	}
}
