package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
)

// Signing UX, phase 1 (PROTOCOL.md 12.1a, 2026-12-03): a chain started by the CLI gains a passkey through a pending
// request that the CLI approves, the dashboard finds a CLI's pending request by key, and a reset can be rooted by a
// passkey whose signature is the recent check.

// cliRootedChain gives u's chain a CLI root as an earlier release stored it. The API refuses a CLI root now (M3), so
// the row is written directly; the chain is then a legacy chain that later passkey operations work on.
func cliRootedChain(t *testing.T, f *pkFixture, u *pkUser) cliKey {
	t.Helper()
	root := newCLIKey(t)
	payload := linkPayload(t, u, root, 0, "", "desktop")
	key := policy.PinnedKey{ID: policy.KeyIDFor(root.pub), Type: policy.KeyTypeEd25519, Public: root.pub}
	sig, err := policy.SignEd25519(key, root.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}}.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Queries().InsertDeviceKeyInGeneration(f.t.Context(), db.InsertDeviceKeyInGenerationParams{
		UserID: u.id, Kind: "CLI", PublicKey: root.pub, Label: "desktop", ChainSeq: 0, LinkEnvelope: canonical, ChainGeneration: 1,
	}); err != nil {
		t.Fatalf("seed CLI root: %v", err)
	}
	return root
}

// tokenAt is token with auth_time.
func (f *pkFixture) tokenAt(u *pkUser, authTime time.Time) string {
	f.t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": u.name,
		"roles": []string{}, "admin": false, "sid": "sid-" + u.name, "iat": now, "exp": now + 300,
		"auth_time": authTime.Unix(),
	}
	return signJWT(f.t, f.key, map[string]any{"alg": "ES256", "kid": testKid, "typ": "JWT"}, claims)
}

// registerPasskey gives u a passkey after its chain exists (Portal's P1 now lists it).
func registerPasskey(t *testing.T, f *pkFixture, u *pkUser) {
	t.Helper()
	u.passkey = newTestPasskey(t)
	u.hasPasskey = true
	if _, err := f.st.Pool().Exec(t.Context(),
		`UPDATE directory_users SET has_passkey = true, passkey_key_ids = $2 WHERE id = $1`,
		u.id, []string{policy.KeyIDFor(u.passkey.cose)}); err != nil {
		t.Fatal(err)
	}
}

func TestPendingPasskeyLinkApprovedByCLI(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("cli-first", false)
	root := cliRootedChain(t, f, u)
	registerPasskey(t, f, u)

	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/pending", u, map[string]any{
		"kind": "PASSKEY", "label": "iCloud 鑰匙圈",
		"publicKey":    policy.EncodeBase64URL(u.passkey.cose),
		"credentialId": policy.EncodeBase64URL(u.passkey.credID),
	})
	if status != http.StatusCreated {
		t.Fatalf("create: status %d: %s", status, raw)
	}
	var created struct {
		Code  string   `json:"code"`
		Words []string `json:"words"`
	}
	mustJSON(t, raw, &created)
	if len(created.Words) != len(wordlist.Fingerprint(u.passkey.cose)) {
		t.Fatalf("words %v", created.Words)
	}

	// The CLI reads the request: kind PASSKEY, the passkey's key ID, and a draft at chainSeq 1 after the CLI root.
	st, raw := f.do(http.MethodGet, "/api/v1/device-link-requests/"+created.Code, u, nil)
	if st != http.StatusOK {
		t.Fatalf("get: %d %s", st, raw)
	}
	var got struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
		Draft struct {
			Payload  string  `json:"payload"`
			ChainSeq float64 `json:"chainSeq"`
		} `json:"draft"`
	}
	mustJSON(t, raw, &got)
	if got.Kind != "PASSKEY" || got.KeyID != policy.KeyIDFor(u.passkey.cose) || got.Draft.ChainSeq != 1 {
		t.Fatalf("request %+v", got)
	}
	payload, err := policy.DecodeBase64URL(got.Draft.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var link policy.DeviceLink
	mustJSON(t, payload, &link)
	if link.NewKey.Type != policy.KeyTypeWebAuthn || link.NoiseKey != "" || link.NewKey.KeyID != got.KeyID {
		t.Fatalf("draft link %+v", link)
	}

	// The CLI root signs the draft; the passkey joins the chain as kind PASSKEY with its credential ID.
	rootKey := policy.PinnedKey{ID: policy.KeyIDFor(root.pub), Type: policy.KeyTypeEd25519, Public: root.pub}
	sig, err := policy.SignEd25519(rootKey, root.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/pending/"+created.Code+"/link", u, map[string]any{
		"link": policy.Envelope{Payload: got.Draft.Payload, Signatures: []policy.Signature{sig}},
	})
	if status != http.StatusCreated {
		t.Fatalf("link: %d %s", status, raw)
	}
	_, items := f.listKeys(u)
	if len(items) != 2 || items[1].Kind != "PASSKEY" || items[1].ChainSeq != 1 {
		t.Fatalf("chain %+v", items)
	}

	// The new passkey now signs a later link like any chain key.
	next := newCLIKey(t)
	head, err := policy.ChainEntryHash(payload)
	if err != nil {
		t.Fatal(err)
	}
	later := linkPayload(t, u, next, 2, head, "laptop")
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{
		"kind": "CLI", "label": "laptop", "publicKey": policy.EncodeBase64URL(next.pub),
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(later), Signatures: []policy.Signature{u.passkey.assert(t, later, 0, "", "")}},
	})
	if status != http.StatusCreated {
		t.Fatalf("passkey signs after joining: %d %s", status, raw)
	}
}

func TestPendingPasskeyLinkRefusals(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("refusals", true)
	body := func(p *testPasskey) map[string]any {
		return map[string]any{
			"kind": "PASSKEY", "label": "Passkey",
			"publicKey": policy.EncodeBase64URL(p.cose), "credentialId": policy.EncodeBase64URL(p.credID),
		}
	}
	// No chain yet: the passkey roots the chain itself.
	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/pending", u, body(u.passkey))
	f.expectCode(status, raw, http.StatusConflict, "chain_empty")

	doc := chainRootDoc(t, u, time.Now())
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	if status, raw := f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{"chainRoot": signed}); status != http.StatusCreated {
		t.Fatalf("root: %d %s", status, raw)
	}
	// Already in the chain.
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/pending", u, body(u.passkey))
	f.expectCode(status, raw, http.StatusConflict, "device_key_duplicate")
	// A passkey Portal does not list for the account.
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/pending", u, body(newTestPasskey(t)))
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "passkey_not_registered")
}

func TestListPendingLinks(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("lister", true)
	other := f.addUser("other", true)
	pub, _, noise := newPendingCLI(t)
	code, _ := f.createPending(u, pub, noise, "laptop")
	otherPub, _, otherNoise := newPendingCLI(t)
	f.createPending(other, otherPub, otherNoise, "theirs")

	status, raw := f.do(http.MethodGet, "/api/v1/device-link-requests", u, nil)
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, raw)
	}
	var out struct {
		Items []struct {
			Code  string `json:"code"`
			Kind  string `json:"kind"`
			KeyID string `json:"keyId"`
		} `json:"items"`
	}
	mustJSON(t, raw, &out)
	if len(out.Items) != 1 || out.Items[0].Code != code || out.Items[0].Kind != "CLI" || out.Items[0].KeyID != policy.KeyIDFor(pub) {
		t.Fatalf("items %+v", out.Items)
	}
}

func TestResetWithPasskeyRoot(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("resetter", false)
	cliRootedChain(t, f, u)
	registerPasskey(t, f, u)

	// No auth_time in the token: the passkey's signature is the recent verification, and 8 minutes is inside the
	// 10-minute window shared with Portal (auth.RecentSignInWindow).
	doc := chainRootDoc(t, u, time.Now().Add(-8*time.Minute))
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"chainRoot": signed})
	if status != http.StatusCreated {
		t.Fatalf("reset: %d %s", status, raw)
	}
	rootKeyID, items := f.listKeys(u)
	if rootKeyID != policy.KeyIDFor(u.passkey.cose) {
		t.Fatalf("root %s, want the passkey", rootKeyID)
	}
	live := 0
	for _, k := range items {
		if k.RevokedAt == nil {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("live keys after reset %d, want 1: %+v", live, items)
	}

	// A stale document, both roots at once, and an unregistered passkey are refused.
	stale := chainRootDoc(t, u, time.Now().Add(-11*time.Minute))
	staleEnv := policy.Envelope{Payload: policy.EncodeBase64URL(stale), Signatures: []policy.Signature{u.passkey.assert(t, stale, 0, "", "")}}
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"chainRoot": staleEnv})
	f.expectCode(status, raw, http.StatusForbidden, "recent_verification_required")
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"chainRoot": signed, "root": signed})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "root_invalid")
	stranger := newTestPasskey(t)
	foreign := chainRootDocFor(t, u, stranger, time.Now())
	foreignEnv := policy.Envelope{Payload: policy.EncodeBase64URL(foreign), Signatures: []policy.Signature{stranger.assert(t, foreign, 0, "", "")}}
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"chainRoot": foreignEnv})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "passkey_not_registered")

	// A CLI root cannot reset a chain (M3), whatever the sign-in age.
	cli := newCLIKey(t)
	payload := linkPayload(t, u, cli, 0, "", "desktop")
	key := policy.PinnedKey{ID: policy.KeyIDFor(cli.pub), Type: policy.KeyTypeEd25519, Public: cli.pub}
	sig, err := policy.SignEd25519(key, cli.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	rootEnv := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}}
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys/reset", u, map[string]any{"root": rootEnv})
	f.expectCode(status, raw, http.StatusForbidden, "passkey_root_required")
}

func chainRootDoc(t *testing.T, u *pkUser, at time.Time) []byte {
	t.Helper()
	return chainRootDocFor(t, u, u.passkey, at)
}

func chainRootDocFor(t *testing.T, u *pkUser, p *testPasskey, at time.Time) []byte {
	t.Helper()
	ts := policy.NewTimestamp(at)
	doc, err := jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(p.credID),
		PublicKey: policy.EncodeBase64URL(p.cose), IssuedAt: &ts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
