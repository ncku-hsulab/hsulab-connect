package adminroster_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// linkEnvelope is a stored link: its payload is only hashed here, not verified.
func linkEnvelope(t *testing.T, label string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"type": "hsulab.device-link/1", "label": label})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"payload": policy.EncodeBase64URL(payload), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestRevokedKeysAfterChainReset: a chain reset keeps the old generation's revoked rows and starts a new generation. The
// revoked keys of the old generation still have their head read from their own generation (C-1): the loader does not fail
// on the new generation's positions.
func TestRevokedKeysAfterChainReset(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	q := st.Queries()
	user := uuid.New()
	if err := q.UpsertDirectoryUser(ctx, db.UpsertDirectoryUserParams{
		ID: user, Username: "reset-user", Status: "ACTIVE", HasPasskey: true, RoleIds: []uuid.UUID{},
		PasskeyKeyIds: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	// Generation 1: a root and a machine link, both revoked at chain length 2 by the reset.
	root, err := q.InsertDeviceKeyInGeneration(ctx, db.InsertDeviceKeyInGenerationParams{
		UserID: user, Kind: "CLI", PublicKey: []byte{1, 1, 1, 1}, Label: "old root", ChainSeq: 0,
		LinkEnvelope: linkEnvelope(t, "old root"), ChainGeneration: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.InsertDeviceKeyInGeneration(ctx, db.InsertDeviceKeyInGenerationParams{
		UserID: user, Kind: "CLI", PublicKey: []byte{2, 2, 2, 2}, Label: "old machine", ChainSeq: 1,
		SignedByID: uuid.NullUUID{UUID: root.ID, Valid: true}, Signature: []byte{1},
		LinkEnvelope: linkEnvelope(t, "old machine"), ChainGeneration: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx,
		"UPDATE user_device_keys SET revoked_at = now(), revoked_at_chain_seq = 2, revocation_unsigned_reason = 'reset' WHERE user_id = $1 AND chain_generation = 1",
		user); err != nil {
		t.Fatal(err)
	}
	// Generation 2: the new root, live. Its positions are 0 and up; the revoked generation-1 positions are not in it.
	if _, err := q.InsertDeviceKeyInGeneration(ctx, db.InsertDeviceKeyInGenerationParams{
		UserID: user, Kind: "PASSKEY", PublicKey: []byte{9, 9, 9, 9}, Label: "new", ChainSeq: 0,
		LinkEnvelope: linkEnvelope(t, "new"), ChainGeneration: 2,
	}); err != nil {
		t.Fatal(err)
	}

	records, err := adminroster.LoadRevokedKeys(ctx, q)
	if err != nil {
		t.Fatalf("revoked keys after a reset: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records %d, want the two revoked generation-1 keys", len(records))
	}
	for _, r := range records {
		if r.ChainSeq != 2 || r.HeadHash == "" || r.UserID != user {
			t.Fatalf("record %+v: want position 2 and the head of its own generation", r)
		}
	}
}
