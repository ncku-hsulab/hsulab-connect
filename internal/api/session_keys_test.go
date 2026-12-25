package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Login-bound browser signing (PROTOCOL.md 12.3.9): session key registration, uploads signed by a session key and
// approval on another device. Keys are generated per test; nothing here is a real key.

// testSessionKey is a browser session key (P-256), test-only.
type testSessionKey struct {
	priv  *ecdsa.PrivateKey
	point []byte
	keyID string
}

func newSessionKey(t *testing.T) testSessionKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return testSessionKey{priv: priv, point: point, keyID: policy.KeyIDFor(point)}
}

// sign makes a p256 signature: r||s over SHA-256(payload).
func (k testSessionKey) sign(t *testing.T, payload []byte) policy.Signature {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return policy.Signature{Type: policy.KeyTypeP256, KeyID: k.keyID, Signature: policy.EncodeBase64URL(raw)}
}

// delegation is the hsulab.session-key/1 envelope that passkey signs for k.
func delegation(t *testing.T, passkey *testPasskey, k testSessionKey, label string, issued, expires time.Time) policy.Envelope {
	t.Helper()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	payload, err := jcs.Marshal(policy.SessionKeyDoc{
		Type: policy.TypeSessionKey, PublicKey: policy.EncodeBase64URL(k.point), KeyID: k.keyID, Label: label,
		Nonce: policy.EncodeBase64URL(nonce), IssuedAt: policy.NewTimestamp(issued), ExpiresAt: policy.NewTimestamp(expires),
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{passkey.assert(t, payload, 0, "", "")}}
}

// tokenSID is a pkFixture token for u with the given sid.
func (f *pkFixture) tokenSID(u *pkUser, sid string) string {
	f.t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": u.name,
		"roles": []string{}, "admin": false, "sid": sid, "iat": now, "exp": now + 300,
	}
	return signJWT(f.t, f.key, map[string]any{"alg": "ES256", "kid": testKid, "typ": "JWT"}, claims)
}

func outboxData(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var ev struct {
		Data map[string]any `json:"data"`
	}
	mustJSON(t, raw, &ev)
	return ev.Data
}

func TestSessionKeyRegistration(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("browser", true)
	sk := newSessionKey(t)
	now := time.Now()
	root := map[string]any{
		"credentialId": policy.EncodeBase64URL(u.passkey.credID), "publicKey": policy.EncodeBase64URL(u.passkey.cose),
	}

	// Empty chain: the Passkey must be named, then the delegation roots the chain.
	del := delegation(t, u.passkey, sk, "Safari · MacBook", now, now.Add(24*time.Hour))
	status, raw := f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{"delegation": del})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "passkey_root_required")
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{"delegation": del, "passkeyRoot": root})
	if status != http.StatusCreated {
		t.Fatalf("register: %d %s", status, raw)
	}
	var created struct {
		ID    string `json:"id"`
		KeyID string `json:"keyId"`
		Label string `json:"label"`
	}
	mustJSON(t, raw, &created)
	if created.KeyID != sk.keyID || created.Label != "Safari · MacBook" {
		t.Fatalf("created %+v", created)
	}
	rootKeyID, items := f.listKeys(u)
	if rootKeyID != policy.KeyIDFor(u.passkey.cose) || len(items) != 1 || items[0].Kind != "PASSKEY" {
		t.Fatalf("root %s items %+v", rootKeyID, items)
	}
	events := f.chainEvents(u)
	if len(events) != 1 || events[0]["method"] != "passkey" {
		t.Fatalf("chain events %v", events)
	}

	// A re-bind (fresh sign-in assertion for the same key) replaces the delegation in place.
	again := delegation(t, u.passkey, sk, "Safari · MacBook", now.Add(10*time.Second), now.Add(48*time.Hour))
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{"delegation": again})
	if status != http.StatusCreated {
		t.Fatalf("re-bind: %d %s", status, raw)
	}
	var rebound struct {
		ID string `json:"id"`
	}
	mustJSON(t, raw, &rebound)
	if rebound.ID != created.ID {
		t.Fatalf("re-bind made a new row %s, want %s", rebound.ID, created.ID)
	}

	// GET /device-keys lists it apart from the chain; current follows the token's sid.
	status, raw = f.do(http.MethodGet, "/api/v1/device-keys", u, nil)
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, raw)
	}
	var listed struct {
		Items       []json.RawMessage `json:"items"`
		SessionKeys []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessionKeys"`
	}
	mustJSON(t, raw, &listed)
	if len(listed.Items) != 1 || len(listed.SessionKeys) != 1 || !listed.SessionKeys[0].Current {
		t.Fatalf("listed %s", raw)
	}
	status, raw = f.postWithTokenMethod(http.MethodGet, f.tokenSID(u, "sid-elsewhere"), "/api/v1/device-keys", nil)
	mustJSON(t, raw, &listed)
	if status != http.StatusOK || listed.SessionKeys[0].Current {
		t.Fatalf("current from another sid: %d %s", status, raw)
	}

	// A delegation signed by a CLI key is refused: only a Passkey delegates.
	cli := newCLIKey(t)
	payload, err := policy.DecodeBase64URL(del.Payload)
	if err != nil {
		t.Fatal(err)
	}
	cliSig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(cli.pub), Type: policy.KeyTypeEd25519, Public: cli.pub}, cli.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{
		"delegation": policy.Envelope{Payload: del.Payload, Signatures: []policy.Signature{cliSig}},
	})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "session_key_invalid")

	// A registered Passkey that is not in the chain is refused.
	other := newTestPasskey(t)
	if _, err := f.st.Pool().Exec(t.Context(), `UPDATE directory_users SET passkey_key_ids = $2 WHERE id = $1`,
		u.id, []string{policy.KeyIDFor(u.passkey.cose), policy.KeyIDFor(other.cose)}); err != nil {
		t.Fatal(err)
	}
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{
		"delegation": delegation(t, other, newSessionKey(t), "Chrome", now, now.Add(time.Hour)),
	})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "passkey_not_in_chain")

	// So is a computer of the chain: only a Passkey delegates.
	computer := newCLIKey(t)
	link := linkPayload(t, u, computer, 1, "", "laptop")
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{
		"kind": "CLI", "label": "laptop", "publicKey": policy.EncodeBase64URL(computer.pub),
		"link": policy.NewEnvelope(link, u.passkey.assert(t, link, 0, "", "")),
	})
	if status != http.StatusCreated {
		t.Fatalf("add a computer: %d %s", status, raw)
	}
	byComputer := delegation(t, u.passkey, newSessionKey(t), "Chrome", now, now.Add(time.Hour))
	byComputer.Signatures[0].KeyID = policy.KeyIDFor(computer.pub)
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{"delegation": byComputer})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "passkey_not_in_chain")

	// A stale sign-in time is refused.
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{
		"delegation": delegation(t, u.passkey, newSessionKey(t), "Chrome", now.Add(-10*time.Minute), now.Add(time.Hour)),
	})
	f.expectCode(status, raw, http.StatusUnprocessableEntity, "issued_at_not_recent")

	// Revoking the Passkey takes its session keys with it, on the revocation feed.
	revokeUnsigned(t, f.st, u.id, policy.KeyIDFor(u.passkey.cose), "reset")
	var revokedAt *time.Time
	if err := f.st.Pool().QueryRow(t.Context(), `SELECT revoked_at FROM session_keys WHERE id = $1`, created.ID).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	if revokedAt == nil {
		t.Fatal("session key survived the revocation of its Passkey")
	}
	if n := countFeedKeyRevocations(t, f, sk.keyID); n != 1 {
		t.Fatalf("%d feed revocations for the session key, want 1", n)
	}
	// A revoked key cannot come back.
	status, raw = f.do(http.MethodPost, "/api/v1/session-keys", u, map[string]any{"delegation": delegation(t, u.passkey, sk, "Safari", now, now.Add(time.Hour))})
	if status == http.StatusCreated {
		t.Fatalf("revoked key registered again: %s", raw)
	}
}

// postWithTokenMethod sends a request with an explicit token.
func (f *pkFixture) postWithTokenMethod(method, token, path string, body any) (int, []byte) {
	f.t.Helper()
	if method == http.MethodPost {
		return f.postWithToken(token, path, body)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, f.ts.URL+path, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
	}
	return resp.StatusCode, out
}

// countFeedKeyRevocations counts device_key revocation feed items for keyID.
func countFeedKeyRevocations(t *testing.T, f *pkFixture, keyID string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' IN ('device_key', 'session_key') AND payload->>'keyId' = $1`, keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pgTimestampOf(at time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: at, Valid: true} }

// --- uploads (shared harness with a controllable clock) ---

// signingFixture is the shared harness whose owner has a Passkey in the chain and a registered session key.
type signingFixture struct {
	*fixture
	offset  *atomic.Int64
	passkey *testPasskey
	links   []policy.Envelope // the owner's chain, root first
	machine uuid.UUID
}

func (sf *signingFixture) advance(d time.Duration) { sf.offset.Add(int64(d)) }
func (sf *signingFixture) clock() time.Time        { return time.Now().Add(time.Duration(sf.offset.Load())) }

func newSigningFixture(t *testing.T) *signingFixture {
	t.Helper()
	return newSigningFixtureWith(t, nil)
}

// newSigningFixtureWith is newSigningFixture with an SSH certificate authority (nil: no certificates).
func newSigningFixtureWith(t *testing.T, signer api.SSHSigner) *signingFixture {
	t.Helper()
	offset := &atomic.Int64{}
	f := newFixtureOpts(t, signer, func(c *api.Config) {
		c.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	})
	sf := &signingFixture{fixture: f, offset: offset, passkey: newTestPasskey(t)}
	owner := f.users["owner"]
	if _, err := f.st.Pool().Exec(t.Context(), `UPDATE directory_users SET has_passkey = true, passkey_key_ids = $2 WHERE id = $1`,
		owner.id, []string{policy.KeyIDFor(sf.passkey.cose)}); err != nil {
		t.Fatal(err)
	}
	// The machine is enrolled first (its approval proves the chain by the root link alone); then the CLI root adds the
	// Passkey to the chain after the MACHINE link.
	sf.machine = f.enrollMachine("owner", "gpu-session", "PERSONAL")
	chain := sf.ownerChain()
	lastRaw, err := policy.DecodeBase64URL(chain[len(chain)-1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	head, err := policy.ChainEntryHash(lastRaw)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: owner.id.String(), ChainSeq: uint64(len(chain)), PrevHash: head,
		NewKey: policy.SignerRef{KeyID: policy.KeyIDFor(sf.passkey.cose), Type: policy.KeyTypeWebAuthn, PublicKey: policy.EncodeBase64URL(sf.passkey.cose), Label: "Passkey"},
		Label:  "Passkey",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(owner.pub), Type: policy.KeyTypeEd25519, Public: owner.pub}, owner.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	linkEnv := policy.NewEnvelope(payload, sig)
	res := f.call("POST", "/api/v1/device-keys", "owner", map[string]any{
		"kind": "PASSKEY", "label": "Passkey", "publicKey": policy.EncodeBase64URL(sf.passkey.cose),
		"credentialId": policy.EncodeBase64URL(sf.passkey.credID), "link": linkEnv,
	})
	f.expect(res, http.StatusCreated, "link passkey")
	sf.links = sf.ownerChain()
	return sf
}

// ownerChain returns the owner's full chain from GET /device-keys.
func (sf *signingFixture) ownerChain() []policy.Envelope {
	sf.t.Helper()
	res := sf.call("GET", "/api/v1/device-keys", "owner", nil)
	sf.expect(res, http.StatusOK, "device keys")
	var keys struct {
		Links []policy.Envelope `json:"links"`
	}
	mustJSON(sf.t, res.body, &keys)
	return keys.Links
}

// callSID calls as name with the given sid.
func (sf *signingFixture) callSID(method, path, name, sid string, body any) response {
	sf.t.Helper()
	tok := sf.token(name, func(c map[string]any) { c["sid"] = sid })
	return sf.callWith(method, path, "", body, map[string]string{"Authorization": "Bearer " + tok})
}

// register registers a session key for the owner under sid, with the delegation issued at the fixture's clock.
func (sf *signingFixture) register(sk testSessionKey, sid, label string, lifetime time.Duration) (string, policy.Envelope) {
	sf.t.Helper()
	at := sf.clock()
	del := delegation(sf.t, sf.passkey, sk, label, at, at.Add(lifetime))
	res := sf.callSID("POST", "/api/v1/session-keys", "owner", sid, map[string]any{"delegation": del})
	sf.expect(res, http.StatusCreated, "register session key")
	var out struct {
		ID string `json:"id"`
	}
	mustJSON(sf.t, res.body, &out)
	return out.ID, del
}

// sessionPolicy builds the next version, lets mutate change it, and signs it with sk through del.
func (sf *signingFixture) sessionPolicy(sk testSessionKey, del policy.Envelope, mutate func(*policy.MachinePolicy)) policy.Envelope {
	sf.t.Helper()
	version, head, doc := sf.draftOf("owner", sf.machine)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(sf.clock())
	if mutate != nil {
		mutate(&doc)
	}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		sf.t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sk.sign(sf.t, payload))
	d := del
	env.Chains = []policy.ChainProof{{Links: sf.links, Delegation: &d}}
	return env
}

func (sf *signingFixture) upload(sid string, env policy.Envelope) response {
	sf.t.Helper()
	return sf.callSID("POST", "/api/v1/machines/"+sf.machine.String()+"/policy", "owner", sid, env)
}

func addService(name string, port int) func(*policy.MachinePolicy) {
	return func(d *policy.MachinePolicy) {
		d.Services = append(d.Services, policy.Service{Name: name, Protocol: "HTTP", Port: port})
	}
}

// sessionSignedEvents returns the data of every connect.session_signed event.
func sessionSignedEvents(t *testing.T, f *fixture) []map[string]any {
	t.Helper()
	rows, err := f.st.Pool().Query(t.Context(), "SELECT payload FROM bridge_outbox WHERE id LIKE 'connect.session_signed:%' ORDER BY created_at")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, outboxData(t, raw))
	}
	return out
}

func feedRevocationsFor(t *testing.T, f *fixture, keyID string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' IN ('device_key', 'session_key') AND payload->>'keyId' = $1`, keyID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSessionSignedUploads(t *testing.T) {
	sf := newSigningFixture(t)
	sk := newSessionKey(t)
	keyRow, del := sf.register(sk, "sid-owner", "Safari · MacBook", 24*time.Hour)

	// A lower-risk change signed by the session key, with the delegation in the proof.
	res := sf.upload("sid-owner", sf.sessionPolicy(sk, del, addService("web", 8080)))
	sf.expect(res, http.StatusCreated, "session-signed services change")
	events := sessionSignedEvents(t, sf.fixture)
	if len(events) != 1 || events[0]["highRisk"] != false || events[0]["deviceLabel"] != "Safari · MacBook" ||
		events[0]["documentKind"] != policy.TypeMachinePolicy || events[0]["machineName"] != "gpu-session" {
		t.Fatalf("session_signed events %v", events)
	}
	assertExactKeys(t, events[0], "deviceLabel", "documentKind", "machineName", "highRisk")
	var lastUsed *time.Time
	if err := sf.st.Pool().QueryRow(t.Context(), `SELECT last_used_at FROM session_keys WHERE id = $1`, keyRow).Scan(&lastUsed); err != nil || lastUsed == nil {
		t.Fatalf("last_used_at not set: %v", err)
	}

	// High-risk within 10 minutes of the sign-in is accepted and notified as such.
	res = sf.upload("sid-owner", sf.sessionPolicy(sk, del, func(d *policy.MachinePolicy) { d.SSH.Enabled = true }))
	sf.expect(res, http.StatusCreated, "high-risk inside the window")
	if events = sessionSignedEvents(t, sf.fixture); len(events) != 2 || events[1]["highRisk"] != true {
		t.Fatalf("events %v", events)
	}

	// From another sign-in the key is refused.
	expectProblem(t, sf.upload("sid-other", sf.sessionPolicy(sk, del, addService("api", 9000))), http.StatusUnprocessableEntity, "session_key_other_session")

	// Twenty minutes later a high-risk change is stale; a lower-risk one still goes through.
	sf.advance(20 * time.Minute)
	expectProblem(t, sf.upload("sid-owner", sf.sessionPolicy(sk, del, func(d *policy.MachinePolicy) { d.AdminsAllowed.Tunnel = true })),
		http.StatusUnprocessableEntity, policy.CodeSessionKeyStale)
	sf.expect(sf.upload("sid-owner", sf.sessionPolicy(sk, del, addService("api", 9000))), http.StatusCreated, "lower-risk later")

	// A document dated more than 5 minutes from Connect's clock is refused.
	expectProblem(t, sf.upload("sid-owner", sf.sessionPolicy(sk, del, func(d *policy.MachinePolicy) {
		d.IssuedAt = policy.NewTimestamp(sf.clock().Add(-6 * time.Minute))
		d.Services = append(d.Services, policy.Service{Name: "old", Protocol: "HTTP", Port: 7000})
	})), http.StatusUnprocessableEntity, "issued_at_not_recent")

	// Revoked: refused, and the revocation is on the feed.
	sf.expect(sf.callSID("POST", "/api/v1/session-keys/"+keyRow+"/revoke", "owner", "sid-owner", nil), http.StatusOK, "revoke session key")
	expectProblem(t, sf.upload("sid-owner", sf.sessionPolicy(sk, del, addService("late", 7001))), http.StatusUnprocessableEntity, "session_key_unknown")
	if n := feedRevocationsFor(t, sf.fixture, sk.keyID); n != 1 {
		t.Fatalf("%d feed revocations, want 1", n)
	}
	// Another person cannot revoke it (404), and revoking twice conflicts.
	expectProblem(t, sf.call("POST", "/api/v1/session-keys/"+keyRow+"/revoke", "member", nil), http.StatusNotFound, "not_found")
	expectProblem(t, sf.callSID("POST", "/api/v1/session-keys/"+keyRow+"/revoke", "owner", "sid-owner", nil), http.StatusConflict, "session_key_revoked")

	// Expired: a key with a short life is refused once it ends.
	short := newSessionKey(t)
	_, shortDel := sf.register(short, "sid-owner", "Firefox", 2*time.Minute)
	sf.advance(3 * time.Minute)
	expectProblem(t, sf.upload("sid-owner", sf.sessionPolicy(short, shortDel, addService("exp", 7002))), http.StatusUnprocessableEntity, policy.CodeSessionKeyExpired)
}

func TestSessionKeysFollowSignOut(t *testing.T) {
	sf := newSigningFixture(t)
	sk := newSessionKey(t)
	keep := newSessionKey(t)
	sf.register(sk, "sid-gone", "Safari", time.Hour)
	sf.register(keep, "sid-owner", "Chrome", time.Hour)
	ctx := t.Context()
	if err := sf.st.Queries().UpsertRevokedSession(ctx, db.UpsertRevokedSessionParams{Sid: "sid-gone", ExpiresAt: pgTimestampOf(time.Now().Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := sf.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		n, err = sessionkeys.RevokeSignedOut(ctx, q)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n != 1 || feedRevocationsFor(t, sf.fixture, sk.keyID) != 1 || feedRevocationsFor(t, sf.fixture, keep.keyID) != 0 {
		t.Fatalf("revoked %d; feed %d / %d", n, feedRevocationsFor(t, sf.fixture, sk.keyID), feedRevocationsFor(t, sf.fixture, keep.keyID))
	}
	res := sf.callSID("GET", "/api/v1/device-keys", "owner", "sid-owner", nil)
	var listed struct {
		SessionKeys []struct {
			KeyID string `json:"keyId"`
		} `json:"sessionKeys"`
	}
	mustJSON(t, res.body, &listed)
	if len(listed.SessionKeys) != 1 || listed.SessionKeys[0].KeyID != keep.keyID {
		t.Fatalf("listed %s", res.body)
	}
}

// --- approval on another device ---

// draftPayload is the next version as canonical bytes, changed by mutate and dated at the fixture's clock.
func (sf *signingFixture) draftPayload(mutate func(*policy.MachinePolicy)) []byte {
	sf.t.Helper()
	version, head, doc := sf.draftOf("owner", sf.machine)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(sf.clock())
	if mutate != nil {
		mutate(&doc)
	}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		sf.t.Fatal(err)
	}
	return payload
}

func (sf *signingFixture) createRequest(sid string, payload []byte) string {
	sf.t.Helper()
	res := sf.callSID("POST", "/api/v1/signing-requests", "owner", sid, map[string]any{
		"payload": policy.EncodeBase64URL(payload), "documentKind": policy.TypeMachinePolicy, "machineId": sf.machine.String(),
	})
	sf.expect(res, http.StatusCreated, "create signing request")
	var out struct {
		ID string `json:"id"`
	}
	mustJSON(sf.t, res.body, &out)
	return out.ID
}

type signingRequestView struct {
	Status      string              `json:"status"`
	DeviceLabel string              `json:"deviceLabel"`
	MachineName string              `json:"machineName"`
	Current     bool                `json:"current"`
	Signature   *policy.Signature   `json:"signature"`
	Chains      []policy.ChainProof `json:"chains"`
}

func (sf *signingFixture) readRequest(id, sid string) signingRequestView {
	sf.t.Helper()
	res := sf.callSID("GET", "/api/v1/signing-requests/"+id, "owner", sid, nil)
	sf.expect(res, http.StatusOK, "read signing request")
	var v signingRequestView
	mustJSON(sf.t, res.body, &v)
	return v
}

func TestSigningRequestFlow(t *testing.T) {
	sf := newSigningFixture(t)
	owner := sf.users["owner"]
	const requester, approver = "sid-lab-pc", "sid-phone"

	// A lab PC with no signer asks; the payload must be canonical and documentKind its type.
	payload := sf.draftPayload(addService("web", 8080))
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests", "owner", requester, map[string]any{
		"payload": policy.EncodeBase64URL(payload), "documentKind": "hsulab.device-link/1",
	}), http.StatusUnprocessableEntity, "document_kind_mismatch")
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests", "owner", requester, map[string]any{
		"payload": policy.EncodeBase64URL([]byte(`{"type":"hsulab.machine-policy/1", "a":1}`)), "documentKind": policy.TypeMachinePolicy,
	}), http.StatusUnprocessableEntity, policy.CodePayloadNotCanonical)
	id := sf.createRequest(requester, payload)
	var ev []byte
	if err := sf.st.Pool().QueryRow(t.Context(), `SELECT payload FROM bridge_outbox WHERE id = $1`, "connect.signing_request:"+id).Scan(&ev); err != nil {
		t.Fatalf("signing_request not queued: %v", err)
	}
	data := outboxData(t, ev)
	if data["requestId"] != id || data["deviceLabel"] != "另一個瀏覽器" || data["machineName"] != "gpu-session" || data["excludeSid"] != requester {
		t.Fatalf("signing_request data %v", data)
	}

	// The other device lists it; another person cannot see it.
	res := sf.callSID("GET", "/api/v1/signing-requests", "owner", approver, nil)
	sf.expect(res, http.StatusOK, "list")
	var list struct {
		Items []signingRequestView `json:"items"`
	}
	mustJSON(t, res.body, &list)
	if len(list.Items) != 1 || list.Items[0].Current {
		t.Fatalf("list %s", res.body)
	}
	expectProblem(t, sf.call("GET", "/api/v1/signing-requests/"+id, "member", nil), http.StatusNotFound, "not_found")

	cliKey := policy.PinnedKey{ID: policy.KeyIDFor(owner.pub), Type: policy.KeyTypeEd25519, Public: owner.pub}
	good, err := policy.SignEd25519(cliKey, owner.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	proof := []policy.ChainProof{{Links: sf.links}}
	// The requesting session cannot answer itself.
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", requester, map[string]any{"signature": good, "chains": proof}),
		http.StatusConflict, "same_session")
	// A signature over other bytes does not verify.
	wrong, err := policy.SignEd25519(cliKey, owner.priv, []byte(`{"other":true}`))
	if err != nil {
		t.Fatal(err)
	}
	res = sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", approver, map[string]any{"signature": wrong, "chains": proof})
	if res.status != http.StatusUnprocessableEntity {
		t.Fatalf("wrong signature: %d %s", res.status, res.body)
	}
	// The CLI key on the other device signs; the requester reads it back and uploads the envelope.
	sf.expect(sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", approver, map[string]any{"signature": good, "chains": proof}),
		http.StatusOK, "approve with the CLI key")
	view := sf.readRequest(id, requester)
	if view.Status != "SIGNED" || view.Signature == nil || view.Signature.KeyID != cliKey.ID || len(view.Chains) != 1 || !view.Current {
		t.Fatalf("signed view %+v", view)
	}
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests/"+id+"/deny", "owner", approver, nil), http.StatusConflict, "request_not_pending")
	env := policy.NewEnvelope(payload, *view.Signature)
	env.Chains = view.Chains
	sf.expect(sf.upload(requester, env), http.StatusCreated, "requester uploads the approved envelope")

	// The phone's session key answers the next request; the lab PC uploads that signature from its own sign-in.
	sk := newSessionKey(t)
	_, del := sf.register(sk, approver, "HsuLab App · iPhone", time.Hour)
	payload = sf.draftPayload(addService("api", 9000))
	id = sf.createRequest(requester, payload)
	sessionSig := sk.sign(t, payload)
	d := del
	sessionProof := []policy.ChainProof{{Links: sf.links, Delegation: &d}}
	// Without the delegation the session key is not trusted.
	res = sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", approver, map[string]any{"signature": sessionSig, "chains": proof})
	if res.status != http.StatusUnprocessableEntity {
		t.Fatalf("session signature without delegation: %d %s", res.status, res.body)
	}
	// A session key of another sign-in cannot answer.
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", "sid-third", map[string]any{"signature": sessionSig, "chains": sessionProof}),
		http.StatusUnprocessableEntity, "session_key_other_session")
	sf.expect(sf.callSID("POST", "/api/v1/signing-requests/"+id+"/signature", "owner", approver, map[string]any{"signature": sessionSig, "chains": sessionProof}),
		http.StatusOK, "approve with the session key")
	view = sf.readRequest(id, requester)
	env = policy.NewEnvelope(payload, *view.Signature)
	env.Chains = view.Chains
	// Only the session that asked may upload it; any other sign-in is refused.
	expectProblem(t, sf.upload("sid-third", env), http.StatusUnprocessableEntity, "session_key_other_session")
	sf.expect(sf.upload(requester, env), http.StatusCreated, "requester uploads the session-signed envelope")
	if events := sessionSignedEvents(t, sf.fixture); len(events) != 1 || events[0]["deviceLabel"] != "HsuLab App · iPhone" {
		t.Fatalf("session_signed %v", events)
	}

	// A request from a sign-in with a session key carries that key's label; deny closes it.
	id = sf.createRequest(approver, sf.draftPayload(addService("x", 7000)))
	if v := sf.readRequest(id, approver); v.DeviceLabel != "HsuLab App · iPhone" {
		t.Fatalf("label %q", v.DeviceLabel)
	}
	sf.expect(sf.callSID("POST", "/api/v1/signing-requests/"+id+"/deny", "owner", requester, nil), http.StatusOK, "deny")
	if v := sf.readRequest(id, approver); v.Status != "DENIED" {
		t.Fatalf("status %s", v.Status)
	}

	// At most three open requests; an expired one no longer counts and reads as EXPIRED.
	first := sf.createRequest(requester, sf.draftPayload(addService("a", 7001)))
	sf.createRequest(requester, sf.draftPayload(addService("b", 7002)))
	sf.createRequest(requester, sf.draftPayload(addService("c", 7003)))
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests", "owner", requester, map[string]any{
		"payload": policy.EncodeBase64URL(sf.draftPayload(addService("d", 7004))), "documentKind": policy.TypeMachinePolicy,
	}), http.StatusConflict, "signing_requests_limit")
	sf.advance(6 * time.Minute)
	if v := sf.readRequest(first, requester); v.Status != "EXPIRED" {
		t.Fatalf("status %s, want EXPIRED", v.Status)
	}
	expectProblem(t, sf.callSID("POST", "/api/v1/signing-requests/"+first+"/signature", "owner", approver, map[string]any{"signature": good, "chains": proof}),
		http.StatusConflict, "request_expired")
	sf.createRequest(requester, sf.draftPayload(addService("e", 7005)))
}
