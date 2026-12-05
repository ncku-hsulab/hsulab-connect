package api_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Production 2026-12-06: a reset rooted in a Passkey that was already in the chain failed with a 500, because
// credential_id was unique across revoked rows too. A live key of the chain is now carried into the new
// generation (never announced as revoked, so daemons keep trusting it); a key that was revoked before is refused
// with a clear 409, since every relay and daemon refuses it by key ID from then on.

// passkeyReset resets u's chain with a chainRoot signed by u's passkey.
func passkeyReset(t *testing.T, f *pkFixture, u *pkUser) (int, []byte) {
	t.Helper()
	doc := chainRootDoc(t, u, time.Now())
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	return f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"chainRoot": signed})
}

// cliReset resets u's chain with a self-signed root by key (needs a recent sign-in).
func cliReset(t *testing.T, f *pkFixture, u *pkUser, key cliKey) (int, []byte) {
	t.Helper()
	payload := linkPayload(t, u, key, 0, "", "desktop")
	pinned := policy.PinnedKey{ID: policy.KeyIDFor(key.pub), Type: policy.KeyTypeEd25519, Public: key.pub}
	sig, err := policy.SignEd25519(pinned, key.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	root := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}}
	return f.postWithToken(f.tokenAt(u, time.Now()), "/api/v1/device-keys/reset", map[string]any{"root": root})
}

// keyRevocations counts the global device_key revocations announced for keyID.
func keyRevocations(t *testing.T, f *pkFixture, keyID string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM feed_items WHERE kind = 'revocation' AND payload->>'revocationKind' = 'device_key' AND payload->>'keyId' = $1`,
		keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func liveKeys(items []listedKey) int {
	n := 0
	for _, k := range items {
		if k.RevokedAt == nil {
			n++
		}
	}
	return n
}

func TestResetWithTheSamePasskeyCarriesIt(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("same-passkey", false)
	cli := cliRootedChain(t, f, u)
	registerPasskey(t, f, u)
	passkeyID := policy.KeyIDFor(u.passkey.cose)

	if status, raw := passkeyReset(t, f, u); status != http.StatusCreated {
		t.Fatalf("first reset: %d %s", status, raw)
	}
	// 重設簽署 again with the same Passkey, now the live root: no unique violation, no 500.
	status, raw := passkeyReset(t, f, u)
	if status != http.StatusCreated {
		t.Fatalf("reset with the live passkey: %d %s", status, raw)
	}
	root, items := f.listKeys(u)
	if root != passkeyID || liveKeys(items) != 1 {
		t.Fatalf("root %s, live %d: %+v", root, liveKeys(items), items)
	}
	// The passkey was carried, never announced as revoked; the replaced CLI root was.
	if n := keyRevocations(t, f, passkeyID); n != 0 {
		t.Fatalf("passkey announced revoked %d times", n)
	}
	if n := keyRevocations(t, f, policy.KeyIDFor(cli.pub)); n != 1 {
		t.Fatalf("CLI root revocations %d, want 1", n)
	}
	status, raw = f.do(http.MethodGet, "/api/v1/device-keys", u, nil)
	var listed struct {
		RetiredKeyIDs []string `json:"retiredKeyIds"`
	}
	mustJSON(t, raw, &listed)
	if slices.Contains(listed.RetiredKeyIDs, passkeyID) || !slices.Contains(listed.RetiredKeyIDs, policy.KeyIDFor(cli.pub)) {
		t.Fatalf("retiredKeyIds %v (status %d)", listed.RetiredKeyIDs, status)
	}
	var carried int
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM user_device_keys WHERE user_id = $1 AND carried_over`, u.id).Scan(&carried); err != nil {
		t.Fatal(err)
	}
	if carried != 1 {
		t.Fatalf("carried rows %d, want 1", carried)
	}
}

func TestResetRefusesAPasskeyRevokedBefore(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("revoked-passkey", false)
	cliRootedChain(t, f, u)
	registerPasskey(t, f, u)
	if status, raw := passkeyReset(t, f, u); status != http.StatusCreated {
		t.Fatalf("reset: %d %s", status, raw)
	}
	// 停止簽署 on the only Passkey: the chain has rows but no live signer (the production state).
	_, items := f.listKeys(u)
	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/"+items[len(items)-1].ID+"/revoke", u, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("revoke: %d %s", status, raw)
	}
	if n := keyRevocations(t, f, policy.KeyIDFor(u.passkey.cose)); n != 1 {
		t.Fatalf("passkey revocations %d, want 1", n)
	}
	// The list names it as retired, so the dashboard shows 已停止簽署.
	status, raw = f.do(http.MethodGet, "/api/v1/device-keys", u, nil)
	var listed struct {
		RetiredKeyIDs []string `json:"retiredKeyIds"`
	}
	mustJSON(t, raw, &listed)
	if !slices.Contains(listed.RetiredKeyIDs, policy.KeyIDFor(u.passkey.cose)) {
		t.Fatalf("retiredKeyIds %v (status %d)", listed.RetiredKeyIDs, status)
	}
	// Restarting with that Passkey is refused clearly instead of a 500 or a chain daemons would refuse.
	status, raw = passkeyReset(t, f, u)
	f.expectCode(status, raw, http.StatusConflict, "root_key_revoked")
	// Another Passkey restarts it.
	registerPasskey(t, f, u)
	if status, raw := passkeyReset(t, f, u); status != http.StatusCreated {
		t.Fatalf("reset with a new passkey: %d %s", status, raw)
	}
}

func TestResetWithTheSameCLIKey(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("same-cli", false)
	cli := cliRootedChain(t, f, u)
	// `hsulab device reset` with the key that is the live root: carried, still one live key.
	status, raw := cliReset(t, f, u, cli)
	if status != http.StatusCreated {
		t.Fatalf("reset with the live CLI key: %d %s", status, raw)
	}
	root, items := f.listKeys(u)
	if root != policy.KeyIDFor(cli.pub) || liveKeys(items) != 1 {
		t.Fatalf("root %s, live %d", root, liveKeys(items))
	}
	if n := keyRevocations(t, f, policy.KeyIDFor(cli.pub)); n != 0 {
		t.Fatalf("carried CLI key announced revoked %d times", n)
	}
	// A new key replaces it; the old one, now revoked, cannot root a chain again.
	next := newCLIKey(t)
	if status, raw := cliReset(t, f, u, next); status != http.StatusCreated {
		t.Fatalf("reset with a new CLI key: %d %s", status, raw)
	}
	status, raw = cliReset(t, f, u, cli)
	f.expectCode(status, raw, http.StatusConflict, "root_key_revoked")
}
