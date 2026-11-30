package storetest

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// SeedMachine inserts a minimal machine row (no policy) and returns its ID. Tests use it to exercise
// the workers without going through the enrollment API.
func SeedMachine(t *testing.T, st *store.Store, name string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	pub := make([]byte, 32)
	copy(pub, id[:])
	_, err := st.Pool().Exec(context.Background(),
		`INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint)
		 VALUES ($1, $2, 'PERSONAL', $3, $4, encode(sha256($4), 'hex'))`,
		id, name, uuid.New(), pub)
	if err != nil {
		t.Fatalf("seed machine: %v", err)
	}
	return id
}

// SeedRoute inserts a directory machine route (as the Portal stream would).
func SeedRoute(t *testing.T, st *store.Store, machineID uuid.UUID, lease *string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := st.Pool().Exec(context.Background(),
		`INSERT INTO directory_machine_routes (route_id, machine_id, host, service, mode, lease, revision)
		 VALUES ($1, $2, 'app.example', 'jupyter', 'AUTO', $3, 1)`, id, machineID, lease)
	if err != nil {
		t.Fatalf("seed route: %v", err)
	}
	return id
}
