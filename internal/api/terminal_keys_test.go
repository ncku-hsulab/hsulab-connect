package api_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Web terminal keys (PROTOCOL.md 12.8): registration against the caller's chain and SSH rights, the relay feed item,
// and the tab closing. Keys are generated per test; nothing here is a real key.

// terminalDoc is a hsulab.terminal-key/1 payload for the owner on machine, issued at at.
func (sf *signingFixture) terminalDoc(machine string, at time.Time) ([]byte, string) {
	sf.t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		sf.t.Fatal(err)
	}
	nk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		sf.t.Fatal(err)
	}
	noise := nk.PublicKey().Bytes()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		sf.t.Fatal(err)
	}
	payload, err := jcs.Marshal(policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: sf.users["owner"].id.String(), MachineID: machine,
		PublicKey: policy.EncodeBase64URL(pub), KeyID: policy.KeyIDFor(pub),
		NoiseKey: policy.EncodeBase64URL(noise), NoiseKeyID: policy.KeyIDFor(noise),
		Label: "終端機 · Safari", Nonce: policy.EncodeBase64URL(nonce),
		IssuedAt: policy.NewTimestamp(at), ExpiresAt: policy.NewTimestamp(at.Add(8 * time.Hour)),
	})
	if err != nil {
		sf.t.Fatal(err)
	}
	return payload, policy.KeyIDFor(pub)
}

func (sf *signingFixture) feedTerminalItems(keyID string) int {
	sf.t.Helper()
	var n int
	if err := sf.st.Pool().QueryRow(sf.t.Context(),
		`SELECT count(*) FROM feed_items WHERE kind = 'terminal_key' AND payload->>'keyId' = $1`, keyID).Scan(&n); err != nil {
		sf.t.Fatal(err)
	}
	return n
}

func TestTerminalKeys(t *testing.T) {
	sf := newSigningFixture(t)
	machine := sf.machine.String()
	register := func(name string, env policy.Envelope) response {
		return sf.callSID("POST", "/api/v1/terminal-keys", name, "sid-owner", map[string]any{"envelope": env})
	}
	byPasskey := func(at time.Time) (policy.Envelope, string) {
		payload, keyID := sf.terminalDoc(machine, at)
		return policy.NewEnvelope(payload, sf.passkey.assert(t, payload, 0, "", "")), keyID
	}

	// SSH with a Portal certificate is not offered yet: no terminal either.
	env, _ := byPasskey(sf.clock())
	sf.expect(register("owner", env), http.StatusConflict, "not offered")

	sf.expect(sf.uploadPolicy("owner", sf.machine, "owner", func(p *policy.MachinePolicy) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert")

	// A Passkey of the chain signs: registered, fed to the relay, open for 10 minutes.
	env, keyID := byPasskey(sf.clock())
	res := register("owner", env)
	sf.expect(res, http.StatusCreated, "passkey-signed")
	var out struct {
		ID        string    `json:"id"`
		KeyID     string    `json:"keyId"`
		OpenUntil time.Time `json:"openUntil"`
	}
	mustJSON(t, res.body, &out)
	if out.KeyID != keyID || sf.feedTerminalItems(keyID) != 1 || out.OpenUntil.Sub(sf.clock()) > 10*time.Minute+time.Second {
		t.Fatalf("registered %s; feed %d", res.body, sf.feedTerminalItems(keyID))
	}
	sf.expect(register("owner", env), http.StatusConflict, "same key twice")

	// Someone without SSH on the machine cannot register one, even with a valid document of their own.
	sf.expect(register("member", env), http.StatusUnprocessableEntity, "another user's document")

	// A session key of this sign-in signs within 10 minutes of its delegation; after that it needs the Passkey again.
	sk := newSessionKey(t)
	sf.register(sk, "sid-owner", "Safari", 24*time.Hour)
	payload, _ := sf.terminalDoc(machine, sf.clock())
	sf.expect(register("owner", policy.NewEnvelope(payload, sk.sign(t, payload))), http.StatusCreated, "session-key-signed")
	sf.advance(11 * time.Minute)
	payload, _ = sf.terminalDoc(machine, sf.clock())
	res = register("owner", policy.NewEnvelope(payload, sk.sign(t, payload)))
	sf.expect(res, http.StatusUnprocessableEntity, "stale session key")
	expectCode(t, res, policy.CodeSessionKeyStale)

	// A session key of another sign-in is refused.
	other := newSessionKey(t)
	sf.register(other, "sid-elsewhere", "Firefox", 24*time.Hour)
	payload, _ = sf.terminalDoc(machine, sf.clock())
	res = register("owner", policy.NewEnvelope(payload, other.sign(t, payload)))
	expectCode(t, res, "session_key_other_session")

	// An old document is refused at registration, before it could never open a stream anyway.
	env, _ = byPasskey(sf.clock().Add(-6 * time.Minute))
	expectCode(t, register("owner", env), "issued_at_not_recent")
	// A document dated more than 30 seconds ahead would stretch the open window past 10 minutes from now.
	env, _ = byPasskey(sf.clock().Add(31 * time.Second))
	expectCode(t, register("owner", env), "issued_at_not_recent")

	// The tab closes: revoked, fed as a device-key revocation, idempotent.
	del := sf.callSID("DELETE", "/api/v1/terminal-keys/"+keyID, "owner", "sid-owner", nil)
	sf.expect(del, http.StatusNoContent, "close")
	sf.expect(sf.callSID("DELETE", "/api/v1/terminal-keys/"+keyID, "owner", "sid-owner", nil), http.StatusNoContent, "close again")
	if n := feedRevocationsFor(t, sf.fixture, keyID); n != 1 {
		t.Fatalf("revocations %d", n)
	}
	sf.expect(sf.callSID("DELETE", "/api/v1/terminal-keys/not-a-key", "owner", "sid-owner", nil), http.StatusNotFound, "bad key id")
}

// A revoked chain root ends no terminal of another Passkey. A chain that holds only its implicit root has no other signer,
// so revoking that root ends it (PROTOCOL.md 12.35, rule 4).
func TestTerminalKeyUnderRevokedRoot(t *testing.T) {
	sf := newSigningFixture(t)
	owner := sf.users["owner"]
	sf.expect(sf.uploadPolicy("owner", sf.machine, "owner", func(p *policy.MachinePolicy) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert")
	register := func() response {
		payload, _ := sf.terminalDoc(sf.machine.String(), sf.clock())
		env := policy.NewEnvelope(payload, sf.passkey.assert(t, payload, 0, "", ""))
		return sf.callSID("POST", "/api/v1/terminal-keys", "owner", "sid-owner", map[string]any{"envelope": env})
	}
	revokeUnsigned(t, sf.st, owner.id, policy.KeyIDFor(owner.pub), "directory")
	sf.expect(register(), http.StatusCreated, "another Passkey under a revoked root")

	implicit, err := policy.PasskeyRootDescriptor(owner.id.String(), sf.passkey.credID, sf.passkey.cose)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := implicit.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sf.st.Queries().InsertDeviceKeyInGeneration(t.Context(), db.InsertDeviceKeyInGenerationParams{
		UserID: owner.id, Kind: "PASSKEY", PublicKey: sf.passkey.cose, Label: "Passkey", LinkEnvelope: stored, ChainGeneration: 2,
	}); err != nil {
		t.Fatal(err)
	}
	sf.expect(register(), http.StatusCreated, "the implicit root itself")
	revokeUnsigned(t, sf.st, owner.id, policy.KeyIDFor(sf.passkey.cose), "directory")
	expectProblem(t, register(), http.StatusUnprocessableEntity, "passkey_not_in_chain")
}

// expectCode fails unless the problem response carries code.
func expectCode(t *testing.T, res response, code string) {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	mustJSON(t, res.body, &p)
	if p.Code != code {
		t.Fatalf("code %q, want %q: %s", p.Code, code, res.body)
	}
}

// Terminal-key registration is limited per user, far above normal use (TerminalKeysPerHour): with one key short of the
// limit registered in the last hour the next registration succeeds, and the one after it is 429 terminal_key_limit.
// The keys before are copies of one real registration, so the test does not sign hundreds of Passkey assertions.
func TestTerminalKeyLimit(t *testing.T) {
	if api.TerminalKeysPerHour < 600 {
		t.Fatalf("limit %d: normal use must never reach it", api.TerminalKeysPerHour)
	}
	sf := newSigningFixture(t)
	machine := sf.machine.String()
	sf.expect(sf.uploadPolicy("owner", sf.machine, "owner", func(p *policy.MachinePolicy) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert")
	register := func() response {
		payload, _ := sf.terminalDoc(machine, sf.clock())
		env := policy.NewEnvelope(payload, sf.passkey.assert(t, payload, 0, "", ""))
		return sf.callSID("POST", "/api/v1/terminal-keys", "owner", "sid-owner", map[string]any{"envelope": env})
	}
	first := register()
	sf.expect(first, http.StatusCreated, "first terminal key")
	var out struct {
		KeyID string `json:"keyId"`
	}
	mustJSON(t, first.body, &out)
	if _, err := sf.st.Pool().Exec(t.Context(), `
		INSERT INTO terminal_keys (user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document,
			issued_at, open_until, expires_at)
		SELECT user_id, machine_id, 'sha256:' || lpad(to_hex(i), 64, '0'), public_key, noise_key, label, sid, signer_key_id,
			document, issued_at, open_until, expires_at
		FROM terminal_keys, generate_series(1, $2::int) AS i WHERE key_id = $1`, out.KeyID, api.TerminalKeysPerHour-2); err != nil {
		t.Fatal(err)
	}
	sf.expect(register(), http.StatusCreated, "the last key under the limit")
	res := register()
	if res.status != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d %s", res.status, res.body)
	}
	expectCode(t, res, "terminal_key_limit")
}
