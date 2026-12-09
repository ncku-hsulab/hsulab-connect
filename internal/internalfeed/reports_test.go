package internalfeed_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// postItems posts the relay's typed report items to /internal/reports and requires 204.
func postItems(t *testing.T, srv *httptest.Server, items ...map[string]any) {
	t.Helper()
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/reports", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("reports status %d", resp.StatusCode)
	}
}

func inventoryHash(t *testing.T, st *store.Store, machine uuid.UUID) string {
	t.Helper()
	var hash *string
	if err := st.Pool().QueryRow(t.Context(), "SELECT inventory_hash FROM machines WHERE id = $1", machine).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == nil {
		return ""
	}
	return *hash
}

// TestTypedInventoryIsStored: an inventory item from a machine's plain report stores its hash, and a repeat changes nothing.
func TestTypedInventoryIsStored(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	hash := strings.Repeat("a", 64)
	item := map[string]any{
		"type": "inventory", "machineId": machine.String(), "at": "2026-12-09T10:00:00Z",
		"hash": hash, "cpuModel": "Test CPU", "cpuCores": 8,
	}
	postItems(t, srv, item)
	if got := inventoryHash(t, st, machine); got != hash {
		t.Fatalf("inventory hash %q, want %q", got, hash)
	}
	postItems(t, srv, item)
	if got := inventoryHash(t, st, machine); got != hash {
		t.Fatalf("repeated inventory changed the hash to %q", got)
	}
}

// TestUnknownReportTypeIsRefused: an item whose type is not a report kind is refused and writes nothing.
func TestUnknownReportTypeIsRefused(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	postItems(t, srv, map[string]any{"type": "machine_report", "machineId": machine.String(), "reportBase64": "AAAA"})
	postItems(t, srv, map[string]any{"type": "inventory", "machineId": machine.String(), "hash": "short"})
	if got := inventoryHash(t, st, machine); got != "" {
		t.Fatalf("refused items wrote the inventory hash %q", got)
	}
}

// signedHostKeys builds a canonical host keys document signed by the machine key, as the daemon does.
func signedHostKeys(t *testing.T, machine uuid.UUID, key ed25519.PrivateKey, issuedAt string, hostKey string) string {
	t.Helper()
	raw, err := jcs.Marshal(map[string]any{
		"type": policy.TypeHostKeys, "machineId": machine.String(), "issuedAt": issuedAt,
		"hostKeys": []any{map[string]any{"algorithm": "ssh-ed25519", "publicKey": hostKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pk, err := policy.NewEd25519Key(key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pk, key, raw)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := policy.NewEnvelope(raw, sig).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return policy.EncodeBase64URL(canonical)
}

// TestHostKeysVerifiedByConnect: connect-api verifies a host_keys report against the machine key it pins itself, so a
// document signed by another key is refused even when the relay forwarded it, and an older signed document cannot roll
// the stored keys back (S3).
func TestHostKeysVerifiedByConnect(t *testing.T) {
	st := storetest.Open(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machine := uuid.New()
	if _, err := st.Pool().Exec(t.Context(),
		`INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint)
		 VALUES ($1, 'hk1', 'PERSONAL', gen_random_uuid(), $2, encode(sha256($2), 'hex'))`, machine, []byte(pub)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	stored := func() string {
		t.Helper()
		var keys *string
		if err := st.Pool().QueryRow(t.Context(), "SELECT host_keys->'hostKeys'->0->>'publicKey' FROM machines WHERE id = $1", machine).Scan(&keys); err != nil {
			t.Fatal(err)
		}
		if keys == nil {
			return ""
		}
		return *keys
	}
	item := func(doc string) map[string]any {
		return map[string]any{"type": "host_keys", "machineId": machine.String(), "signedDocument": doc}
	}

	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	postItems(t, srv, item(signedHostKeys(t, machine, other, "2026-12-09T10:00:00Z", "AAAAforged")))
	if got := stored(); got != "" {
		t.Fatalf("a document signed by another key was stored: %q", got)
	}
	postItems(t, srv, item(signedHostKeys(t, machine, priv, "2026-12-09T10:00:00Z", "AAAAnew")))
	if got := stored(); got != "AAAAnew" {
		t.Fatalf("stored host key %q, want the signed one", got)
	}
	postItems(t, srv, item(signedHostKeys(t, machine, priv, "2026-12-09T09:00:00Z", "AAAAold")))
	if got := stored(); got != "AAAAnew" {
		t.Fatalf("an older document rolled the host keys back to %q", got)
	}
}
