package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// These tests cover POST /device-keys for passkey-rooted chains (PROTOCOL.md 12.1a). They build their own
// fixture: the shared harness roots every chain with a first-use key, which needs auth_time in its tokens.

const passkeyTestRPID = "portal.hsulab.net"

type pkFixture struct {
	t     *testing.T
	st    *store.Store
	ts    *httptest.Server
	key   *ecdsa.PrivateKey
	users map[string]*pkUser
}

type pkUser struct {
	id         uuid.UUID
	name       string
	hasPasskey bool
	passkey    *testPasskey
}

// testPasskey is a P-256 passkey (ES256) with test-only key material.
type testPasskey struct {
	priv   *ecdsa.PrivateKey
	cose   []byte
	credID []byte
}

func newTestPasskey(t *testing.T) *testPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	// COSE_Key: kty=EC2, alg=ES256, crv=P-256, x, y.
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	cred := make([]byte, 16)
	if _, err := rand.Read(cred); err != nil {
		t.Fatal(err)
	}
	return &testPasskey{priv: priv, cose: cose, credID: cred}
}

// assert builds a WebAuthn assertion over payload. flags, origin and challenge can be overridden for negative cases.
func (p *testPasskey) assert(t *testing.T, payload []byte, flags byte, origin, challenge string) policy.Signature {
	t.Helper()
	if flags == 0 {
		flags = 0x05 // UP | UV
	}
	if origin == "" {
		origin = "https://portal.hsulab.net"
	}
	if challenge == "" {
		challenge = policy.HashBase64URL(payload)
	}
	rp := sha256.Sum256([]byte(passkeyTestRPID))
	authData := append(append([]byte{}, rp[:]...), flags)
	authData = binary.BigEndian.AppendUint32(authData, 1)
	clientData, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(clientData)
	message := append(append([]byte{}, authData...), cdHash[:]...)
	digest := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, p.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return policy.Signature{
		Type:              policy.KeyTypeWebAuthn,
		KeyID:             policy.KeyIDFor(p.cose),
		Signature:         policy.EncodeBase64URL(sig),
		AuthenticatorData: policy.EncodeBase64URL(authData),
		ClientDataJSON:    policy.EncodeBase64URL(clientData),
	}
}

func newPKFixture(t *testing.T) *pkFixture {
	t.Helper()
	return newPKFixtureOpts(t, nil)
}

// newPKFixtureOpts is newPKFixture with a hook that changes the server configuration first.
func newPKFixtureOpts(t *testing.T, mutate func(*api.Config)) *pkFixture {
	t.Helper()
	st := storetest.Open(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.NewVerifier(auth.VerifierConfig{Issuer: testIssuer, Audience: testAudience},
		auth.StaticKeys{testKid: &key.PublicKey}, nil)
	cfg := api.Config{
		Audience:        testAudience,
		Issuer:          testIssuer,
		CORSOrigin:      testPortal,
		WebAuthnRPID:    passkeyTestRPID,
		WebAuthnOrigins: []string{testPortal},
		ActionTokenKey:  bytes.Repeat([]byte{7}, 32),
		PublicAPIBase:   "https://connect.hsulab.net/api/v1",
		PortalOrigin:    testPortal,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv := api.New(cfg, api.Deps{Store: st, Verifier: verifier})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &pkFixture{t: t, st: st, ts: ts, key: key, users: map[string]*pkUser{}}
}

// addUser creates a directory user. withPasskey sets hasPasskey (Portal's flag) and gives the user a passkey.
func (f *pkFixture) addUser(name string, withPasskey bool) *pkUser {
	f.t.Helper()
	u := &pkUser{id: uuid.New(), name: name, hasPasskey: withPasskey}
	if withPasskey {
		u.passkey = newTestPasskey(f.t)
	}
	// Portal lists the user's signing passkey in P1 (passkeyKeyIds). The fixture mirrors that list.
	var passkeys []string
	if withPasskey {
		passkeys = []string{policy.KeyIDFor(u.passkey.cose)}
	}
	if err := f.st.Queries().UpsertDirectoryUser(f.t.Context(), db.UpsertDirectoryUserParams{
		ID: u.id, Username: name, Status: "ACTIVE", RoleIds: []uuid.UUID{}, HasPasskey: withPasskey, PasskeyKeyIds: passkeys,
	}); err != nil {
		f.t.Fatal(err)
	}
	f.users[name] = u
	return u
}

// token issues an ES256 access token for u. authTime is optional (the passkey bodies do not need one).
func (f *pkFixture) token(u *pkUser) string {
	f.t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": u.name,
		"roles": []string{}, "admin": false, "sid": "sid-" + u.name, "iat": now, "exp": now + 300,
	}
	return signJWT(f.t, f.key, map[string]any{"alg": "ES256", "kid": testKid, "typ": "JWT"}, claims)
}

// do sends a JSON request and returns the status and body.
func (f *pkFixture) do(method, path string, u *pkUser, body any) (int, []byte) {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, f.ts.URL+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token(u))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	if _, err := out.ReadFrom(resp.Body); err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, out.Bytes()
}

func (f *pkFixture) expectCode(status int, body []byte, want int, code string) {
	f.t.Helper()
	if status != want {
		f.t.Fatalf("status %d, want %d: %s", status, want, body)
	}
	var problem struct {
		Code string `json:"code"`
	}
	mustJSON(f.t, body, &problem)
	if problem.Code != code {
		f.t.Fatalf("code %q, want %q: %s", problem.Code, code, body)
	}
}

// cliKey is a CLI device key (Ed25519) with a Noise key, test-only.
type cliKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newCLIKey(t *testing.T) cliKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cliKey{pub: pub, priv: priv}
}

// linkPayload is a passkey-root link at chainSeq 1 that adds cli, with the given prevHash.
func linkPayload(t *testing.T, u *pkUser, cli cliKey, seq uint64, prev, label string) []byte {
	t.Helper()
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: seq, PrevHash: prev,
		NewKey: policy.SignerRef{
			KeyID: policy.KeyIDFor(cli.pub), Type: policy.KeyTypeEd25519,
			PublicKey: policy.EncodeBase64URL(cli.pub), Label: label,
		},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: label,
	}
	out, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// passkeyRootBody is the {passkeyRoot, link} body for u's passkey signing a link that adds cli.
func passkeyRootBody(t *testing.T, u *pkUser, cli cliKey, payload []byte, sig policy.Signature) map[string]any {
	t.Helper()
	return map[string]any{
		"passkeyRoot": map[string]any{
			"credentialId": policy.EncodeBase64URL(u.passkey.credID),
			"publicKey":    policy.EncodeBase64URL(u.passkey.cose),
		},
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	}
}

type listedKey struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	ChainSeq  uint64  `json:"chainSeq"`
	SignedBy  *string `json:"signedById"`
	PublicKey string  `json:"publicKey"`
	RevokedAt *string `json:"revokedAt"`
	// ProofLength is the key's proof, Links the chain's links[:ProofLength].
	ProofLength int `json:"proofLength"`
	Links       []policy.Envelope
}

func (f *pkFixture) listKeys(u *pkUser) (rootKeyID string, items []listedKey) {
	f.t.Helper()
	status, body := f.do(http.MethodGet, "/api/v1/device-keys", u, nil)
	if status != http.StatusOK {
		f.t.Fatalf("list: status %d: %s", status, body)
	}
	var out struct {
		ChainRootKeyID string            `json:"chainRootKeyId"`
		Links          []policy.Envelope `json:"links"`
		Items          []listedKey       `json:"items"`
	}
	mustJSON(f.t, body, &out)
	for i := range out.Items {
		out.Items[i].Links = out.Links[:out.Items[i].ProofLength]
	}
	return out.ChainRootKeyID, out.Items
}

// chainEvents returns the data of the chain_created events queued for u.
func (f *pkFixture) chainEvents(u *pkUser) []map[string]any {
	f.t.Helper()
	rows, err := f.st.Pool().Query(f.t.Context(),
		"SELECT payload FROM bridge_outbox WHERE id LIKE 'connect.chain_created:%'")
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			f.t.Fatal(err)
		}
		var ev struct {
			Recipient string         `json:"recipient"`
			Data      map[string]any `json:"data"`
		}
		mustJSON(f.t, raw, &ev)
		if ev.Recipient == u.id.String() {
			out = append(out, ev.Data)
		}
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// TestPasskeyRootLinkCreatesChain: {passkeyRoot, link} on an empty chain stores the passkey at chainSeq 0
// and the CLI key at chainSeq 1, notifies once with method passkey, and the proof verifies offline.
func TestPasskeyRootLinkCreatesChain(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("passkey-owner", true)
	cli := newCLIKey(t)
	payload := linkPayload(t, u, cli, 1, "", "laptop")
	sig := u.passkey.assert(t, payload, 0, "", "")

	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, passkeyRootBody(t, u, cli, payload, sig))
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, body)
	}
	var created listedKey
	mustJSON(t, body, &created)
	if created.Kind != "CLI" || created.ChainSeq != 1 {
		t.Fatalf("response is %+v, want the CLI key at chainSeq 1", created)
	}

	rootKeyID, items := f.listKeys(u)
	if len(items) != 2 {
		t.Fatalf("%d chain entries, want 2", len(items))
	}
	if rootKeyID != policy.KeyIDFor(u.passkey.cose) {
		t.Fatalf("chainRootKeyId %s is not the passkey", rootKeyID)
	}
	root, link := items[0], items[1]
	if root.Kind != "PASSKEY" || root.ChainSeq != 0 || root.SignedBy != nil {
		t.Fatalf("root entry %+v", root)
	}
	if link.ChainSeq != 1 || link.SignedBy == nil || *link.SignedBy != root.ID {
		t.Fatalf("link entry %+v is not signed by the root", link)
	}

	// The chain proof for the CLI key is the implicit root followed by the link, and it verifies offline.
	chain, err := policy.VerifyChain(u.id.String(), link.Links, policy.Verifier{RPID: passkeyTestRPID, Origins: []string{testPortal}})
	if err != nil {
		t.Fatalf("offline verification: %v", err)
	}
	if chain.Length != 2 || len(chain.Keys) != 2 || chain.Keys[0].ID != policy.KeyIDFor(u.passkey.cose) {
		t.Fatalf("verified chain length %d keys %d", chain.Length, len(chain.Keys))
	}

	events := f.chainEvents(u)
	if len(events) != 1 {
		t.Fatalf("%d chain_created events, want 1", len(events))
	}
	if events[0]["method"] != "passkey" || events[0]["chainRootKeyId"] != rootKeyID || events[0]["deviceLabel"] != "laptop" {
		t.Fatalf("chain_created payload %v", events[0])
	}

	// A later link signed by the same passkey goes through the normal route and replays the stored root.
	cli2 := newCLIKey(t)
	head := policy.HashBase64URL(payload)
	later := linkPayload(t, u, cli2, 2, head, "phone")
	laterSig := u.passkey.assert(t, later, 0, "", "")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{
		"kind": "CLI", "label": "phone", "publicKey": policy.EncodeBase64URL(cli2.pub),
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(later), Signatures: []policy.Signature{laterSig}},
	})
	if status != http.StatusCreated {
		t.Fatalf("later link: status %d: %s", status, body)
	}
}

// TestPasskeyRootRefusals: the passkey bodies are refused for accounts without a passkey, for a bad
// assertion (UV missing) and for a chain that already exists. Nothing is stored in those cases.
func TestPasskeyRootRefusals(t *testing.T) {
	f := newPKFixture(t)
	cli := newCLIKey(t)

	noPasskey := f.addUser("no-passkey", false)
	fake := newTestPasskey(t)
	fakeUser := &pkUser{id: noPasskey.id, name: noPasskey.name, passkey: fake}
	payload := linkPayload(t, noPasskey, cli, 1, "", "laptop")
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", noPasskey,
		passkeyRootBody(t, fakeUser, cli, payload, fake.assert(t, payload, 0, "", "")))
	f.expectCode(status, body, http.StatusUnprocessableEntity, "passkey_not_registered")

	withKey := f.addUser("uv-missing", true)
	payload = linkPayload(t, withKey, cli, 1, "", "laptop")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", withKey,
		passkeyRootBody(t, withKey, cli, payload, withKey.passkey.assert(t, payload, 0x01, "", "")))
	f.expectCode(status, body, http.StatusUnprocessableEntity, "webauthn_user_verification_missing")
	if _, items := f.listKeys(withKey); len(items) != 0 {
		t.Fatalf("a refused root stored %d entries", len(items))
	}

	// A passkey account must not start its chain with a first-use root.
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", withKey, map[string]any{
		"kind": "CLI", "label": "laptop", "publicKey": policy.EncodeBase64URL(cli.pub),
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{}},
	})
	f.expectCode(status, body, http.StatusForbidden, "passkey_root_required")

	// Once the chain exists, a second passkey root is a conflict.
	good := withKey.passkey.assert(t, payload, 0, "", "")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", withKey, passkeyRootBody(t, withKey, cli, payload, good))
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, body)
	}
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", withKey, passkeyRootBody(t, withKey, newCLIKey(t), payload, good))
	f.expectCode(status, body, http.StatusConflict, "chain_exists")
}

// TestPasskeyRootChallengeAndOriginRefused: a link whose assertion is over another payload, or from another
// origin, is refused with the rule that failed.
func TestPasskeyRootChallengeAndOriginRefused(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("bad-assertion", true)
	cli := newCLIKey(t)
	payload := linkPayload(t, u, cli, 1, "", "laptop")

	badChallenge := u.passkey.assert(t, payload, 0, "", policy.HashBase64URL([]byte("another payload")))
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, passkeyRootBody(t, u, cli, payload, badChallenge))
	f.expectCode(status, body, http.StatusUnprocessableEntity, "webauthn_challenge_mismatch")

	badOrigin := u.passkey.assert(t, payload, 0, "https://evil.example", "")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", u, passkeyRootBody(t, u, cli, payload, badOrigin))
	f.expectCode(status, body, http.StatusUnprocessableEntity, "webauthn_origin_mismatch")
	if _, items := f.listKeys(u); len(items) != 0 {
		t.Fatalf("refused roots stored %d entries", len(items))
	}
}

// TestChainRootDocumentCreatesChain: the dashboard's root-only document stores the passkey at chainSeq 0 and
// notifies with method passkey. A CLI link signed by the passkey then continues it.
func TestChainRootDocumentCreatesChain(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("dashboard-owner", true)
	ts := policy.NewTimestamp(time.Now())
	doc, err := jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(u.passkey.credID),
		PublicKey: policy.EncodeBase64URL(u.passkey.cose), IssuedAt: &ts,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{"chainRoot": signed})
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, body)
	}
	rootKeyID, items := f.listKeys(u)
	if len(items) != 1 || items[0].Kind != "PASSKEY" || rootKeyID != policy.KeyIDFor(u.passkey.cose) {
		t.Fatalf("items %+v root %s", items, rootKeyID)
	}
	if events := f.chainEvents(u); len(events) != 1 || events[0]["method"] != "passkey" {
		t.Fatalf("events %v", events)
	}

	cli := newCLIKey(t)
	link := linkPayload(t, u, cli, 1, policy.HashBase64URL(doc), "laptop")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{
		"kind": "CLI", "label": "laptop", "publicKey": policy.EncodeBase64URL(cli.pub),
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(link), Signatures: []policy.Signature{u.passkey.assert(t, link, 0, "", "")}},
	})
	if status != http.StatusCreated {
		t.Fatalf("link after root document: status %d: %s", status, body)
	}
}

// TestChainRootDocumentRefusals: a stale issuedAt, an account without a passkey and a document signed by
// another passkey are refused.
func TestChainRootDocumentRefusals(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("stale-root", true)
	stale := policy.NewTimestamp(time.Now().Add(-time.Hour))
	doc, err := jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(u.passkey.credID),
		PublicKey: policy.EncodeBase64URL(u.passkey.cose), IssuedAt: &stale,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{"chainRoot": signed})
	f.expectCode(status, body, http.StatusForbidden, "recent_verification_required")

	noPasskey := f.addUser("no-passkey-doc", false)
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", noPasskey, map[string]any{"chainRoot": signed})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "passkey_not_registered")

	fresh := policy.NewTimestamp(time.Now())
	doc, err = jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(u.passkey.credID),
		PublicKey: policy.EncodeBase64URL(u.passkey.cose), IssuedAt: &fresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	other := newTestPasskey(t)
	forged := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{other.assert(t, doc, 0, "", "")}}
	status, body = f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{"chainRoot": forged})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "signer_not_in_previous_set")
}

// TestPasskeyRootNeedsRegisteredKey: a passkey that Portal does not list in passkeyKeyIds cannot root a chain, even
// when the account has a passkey and the assertion verifies (PROTOCOL.md 12.1a, B). The refusal stores nothing.
func TestPasskeyRootNeedsRegisteredKey(t *testing.T) {
	f := newPKFixture(t)
	cli := newCLIKey(t)
	u := f.addUser("unlisted-passkey", true)
	// P1 lists another passkey for the user, not the one that signs.
	other := newTestPasskey(t)
	if err := f.st.Queries().UpsertDirectoryUser(f.t.Context(), db.UpsertDirectoryUserParams{
		ID: u.id, Username: u.name, Status: "ACTIVE", RoleIds: []uuid.UUID{}, HasPasskey: true,
		PasskeyKeyIds: []string{policy.KeyIDFor(other.cose)},
	}); err != nil {
		t.Fatal(err)
	}
	payload := linkPayload(t, u, cli, 1, "", "laptop")
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u,
		passkeyRootBody(t, u, cli, payload, u.passkey.assert(t, payload, 0, "", "")))
	f.expectCode(status, body, http.StatusUnprocessableEntity, "passkey_not_registered")
	if rows := f.chainEvents(u); len(rows) != 0 {
		t.Fatalf("a refused passkey root stored chain events: %v", rows)
	}
}
