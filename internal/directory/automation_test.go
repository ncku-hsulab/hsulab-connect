package directory_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// seedChain stores a live chain for userID: a self-signed CLI root and a MACHINE link signed by it. Keys are
// generated per test; nothing here is a real key.
func seedChain(t *testing.T, st *store.Store, userID uuid.UUID) []db.UserDeviceKey {
	t.Helper()
	ctx := t.Context()
	q := st.Queries()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machinePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootKey := policy.PinnedKey{ID: policy.KeyIDFor(rootPub), Type: policy.KeyTypeEd25519, Public: rootPub}
	signed := func(doc any) ([]byte, []byte, []byte) {
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(rootKey, rootPriv, payload)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := policy.NewEnvelope(payload, sig).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.DecodeBase64URL(sig.Signature)
		if err != nil {
			t.Fatal(err)
		}
		return payload, canonical, raw
	}
	noise := policy.EncodeBase64URL(make([]byte, 32))
	rootPayload, rootEnv, _ := signed(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID.String(), ChainSeq: 0,
		NewKey:   policy.SignerRef{KeyID: rootKey.ID, Type: policy.KeyTypeEd25519, PublicKey: policy.EncodeBase64URL(rootPub), Label: "ci"},
		NoiseKey: noise, Label: "ci",
	})
	root, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: userID, Kind: "CLI", PublicKey: rootPub, Label: "ci", ChainSeq: 0, LinkEnvelope: rootEnv,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, linkEnv, linkSig := signed(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID.String(), ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, PublicKey: policy.EncodeBase64URL(machinePub), Label: "runner"},
		NoiseKey: noise, Label: "runner", Kind: policy.KindMachine,
	})
	link, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: userID, Kind: "MACHINE", PublicKey: machinePub, Label: "runner",
		SignedByID: uuid.NullUUID{UUID: root.ID, Valid: true}, Signature: linkSig, ChainSeq: 1, LinkEnvelope: linkEnv,
	})
	if err != nil {
		t.Fatal(err)
	}
	return []db.UserDeviceKey{root, link}
}

func withAutomation(row map[string]any, v any) map[string]any {
	row["automation"] = v
	return row
}

// TestAutomationFlagParsed: users[].automation is stored as sent, and absent is false.
func TestAutomationFlagParsed(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	yes, no, absent := uuid.New(), uuid.New(), uuid.New()
	in := snapshotInput{
		Users: []map[string]any{
			withAutomation(userRow(yes, "ci-bot", "ACTIVE"), true),
			withAutomation(userRow(no, "person", "ACTIVE"), false),
			userRow(absent, "older", "ACTIVE"),
		},
		Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{},
	}
	p.serve(p.sign(t, 1, in))
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uuid.UUID]bool{yes: true, no: false, absent: false} {
		u, err := st.Queries().GetDirectoryUser(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if u.Automation != want {
			t.Fatalf("user %s automation %v, want %v", u.Username, u.Automation, want)
		}
	}
}

// TestAutomationLeavingActiveRevokesChain (D2): an automation account that is disabled or missing from a snapshot
// loses every live chain key, MACHINE links included, on the revocation and device-key feeds; a person does not, and
// no chain_reset is queued. Later snapshots revoke nothing again.
func TestAutomationLeavingActiveRevokesChain(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	p := newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	disabledBot, removedBot, person := uuid.New(), uuid.New(), uuid.New()
	base := snapshotInput{Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{}}
	active := base
	active.Users = []map[string]any{
		withAutomation(userRow(disabledBot, "ci-bot", "ACTIVE"), true),
		withAutomation(userRow(removedBot, "old-bot", "ACTIVE"), true),
		userRow(person, "person", "ACTIVE"),
	}
	p.serve(p.sign(t, 1, active))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	bots := append(seedChain(t, st, disabledBot), seedChain(t, st, removedBot)...)
	personKeys := seedChain(t, st, person)

	gone := base
	gone.Users = []map[string]any{
		withAutomation(userRow(disabledBot, "ci-bot", "DISABLED"), true),
		userRow(person, "person", "DISABLED"),
	}
	check := func(gen int64) {
		t.Helper()
		p.serve(p.sign(t, gen, gone))
		if err := client.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		for _, k := range bots {
			if n := countWhere(t, st, "SELECT count(*) FROM user_device_keys WHERE id = $1 AND revoked_at IS NOT NULL AND revoked_at_chain_seq = 2", k.ID); n != 1 {
				t.Fatalf("generation %d: %s key %s not revoked at position 2", gen, k.Kind, k.Label)
			}
			keyID := policy.KeyIDFor(k.PublicKey)
			if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'revocation' AND payload->>'revocationKind' = 'device_key' AND payload->>'keyId' = $1", keyID); n != 1 {
				t.Fatalf("generation %d: revocation feed items for %s: %d, want 1", gen, k.Label, n)
			}
			if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'user_chain' AND payload->>'keyId' = $1 AND (payload->>'revoked')::boolean", keyID); n != 1 {
				t.Fatalf("generation %d: device-key feed items for %s: %d, want 1", gen, k.Label, n)
			}
		}
		for _, k := range personKeys {
			if n := countWhere(t, st, "SELECT count(*) FROM user_device_keys WHERE id = $1 AND revoked_at IS NULL", k.ID); n != 1 {
				t.Fatalf("generation %d: a person's key was revoked", gen)
			}
		}
		if n := countWhere(t, st, "SELECT count(*) FROM bridge_outbox WHERE id LIKE 'connect.chain_reset:%'"); n != 0 {
			t.Fatalf("generation %d: chain_reset queued", gen)
		}
		if n := countWhere(t, st, "SELECT count(*) FROM audit_events WHERE action = 'device_chain.revoked'"); n != 2 {
			t.Fatalf("generation %d: audit rows %d, want 2", gen, n)
		}
	}
	check(2)
	check(3)
}
