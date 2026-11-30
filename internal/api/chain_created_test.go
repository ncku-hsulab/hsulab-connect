package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
)

// countOutboxPrefix counts rows of the notify channel whose ID starts with prefix.
func countOutboxPrefix(t *testing.T, f *fixture, prefix string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM bridge_outbox WHERE id LIKE $1", prefix+"%").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// chainCreatedRows counts connect.chain_created rows of the whole outbox.
func chainCreatedRows(t *testing.T, f *fixture) int {
	t.Helper()
	return countOutboxPrefix(t, f, "connect.chain_created:")
}

// TestChainCreatedOnceForPasskeyRootLink: the D6 body {passkeyRoot, link} queues connect.chain_created once for the new
// root. Posting the same body again is refused, and does not queue a second event.
func TestChainCreatedOnceForPasskeyRootLink(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("d6-once", true)
	cli := newCLIKey(t)
	payload := linkPayload(t, u, cli, 1, "", "laptop")
	sig := u.passkey.assert(t, payload, 0, "", "")
	body := passkeyRootBody(t, u, cli, payload, sig)

	status, raw := f.do(http.MethodPost, "/api/v1/device-keys", u, body)
	if status != http.StatusCreated {
		t.Fatalf("status %d: %s", status, raw)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after the root: %d, want 1", n)
	}
	assertExactKeys(t, f.chainEvents(u)[0], "chainRootKeyId", "deviceLabel", "method")
	if f.chainEvents(u)[0]["method"] != "passkey" {
		t.Fatalf("method %v, want passkey", f.chainEvents(u)[0]["method"])
	}
	status, raw = f.do(http.MethodPost, "/api/v1/device-keys", u, body)
	if status == http.StatusCreated {
		t.Fatalf("a replayed root was accepted: %s", raw)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after a replay: %d, want 1", n)
	}
}

// TestChainCreatedOnceForPendingPasskeyLink: the pending-link page's {link, passkeyRoot} on an empty chain queues
// connect.chain_created once. A second use of the code is refused and queues nothing.
func TestChainCreatedOnceForPendingPasskeyLink(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-once", true)
	pub, _, noise := newPendingCLI(t)
	code, _ := f.createPending(u, pub, noise, "laptop")
	_, draft := f.pendingDraft(u, code)
	payload, err := policy.DecodeBase64URL(draft["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sig := u.passkey.assert(t, payload, 0, "", draft["challenge"].(string))
	body := map[string]any{
		"passkeyRoot": map[string]any{
			"credentialId": policy.EncodeBase64URL(u.passkey.credID),
			"publicKey":    policy.EncodeBase64URL(u.passkey.cose),
		},
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	}
	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, body)
	if status >= 300 {
		t.Fatalf("link status %d: %s", status, raw)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after the pending link: %d, want 1", n)
	}
	status, _ = f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, body)
	if status < 400 {
		t.Fatalf("a used code was accepted again (status %d)", status)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after a reused code: %d, want 1", n)
	}
}

// TestChainCreatedOnceForRootDocument: the dashboard's root-only document queues connect.chain_created once.
func TestChainCreatedOnceForRootDocument(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("root-doc-once", true)
	ts := policy.NewTimestamp(time.Now())
	doc, err := jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(u.passkey.credID),
		PublicKey: policy.EncodeBase64URL(u.passkey.cose), IssuedAt: &ts,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"chainRoot": policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}}
	if status, raw := f.do(http.MethodPost, "/api/v1/device-keys", u, body); status != http.StatusCreated {
		t.Fatalf("root document: status %d: %s", status, raw)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events for the root document: %d, want 1", n)
	}
	status, _ := f.do(http.MethodPost, "/api/v1/device-keys", u, body)
	if status == http.StatusCreated {
		t.Fatal("a replayed root document was accepted")
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after a replay: %d, want 1", n)
	}
}

// TestChainCreatedOnceForFirstUseRoot: a user without a passkey starts the chain with a first-use root (the CLI key,
// trusted on first use with a recent sign-in). That queues connect.chain_created once, method first_use.
func TestChainCreatedOnceForFirstUseRoot(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("first-use-once", false)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: 0, PrevHash: "",
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(pub), Type: "ed25519", PublicKey: policy.EncodeBase64URL(pub), Label: "first laptop"},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "first laptop",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"kind": "CLI", "label": "first laptop", "publicKey": policy.EncodeBase64URL(pub),
		"link": policy.NewEnvelope(payload, sig),
	}
	// A recent sign-in is required for a first-use root.
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": u.name,
		"roles": []string{}, "admin": false, "sid": "sid-" + u.name, "iat": now, "auth_time": now, "exp": now + 300,
	}
	token := signJWT(t, f.key, map[string]any{"alg": "ES256", "kid": testKid, "typ": "JWT"}, claims)
	post := func() (int, []byte) {
		return f.postWithToken(token, "/api/v1/device-keys", body)
	}
	status, raw := post()
	if status != http.StatusCreated {
		t.Fatalf("first-use root: status %d: %s", status, raw)
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after the first-use root: %d, want 1", n)
	}
	if got := f.chainEvents(u)[0]["method"]; got != "first_use" {
		t.Fatalf("method %v, want first_use", got)
	}
	if status, _ := post(); status == http.StatusCreated {
		t.Fatal("a replayed first-use root was accepted")
	}
	if n := len(f.chainEvents(u)); n != 1 {
		t.Fatalf("chain_created events after a replay: %d, want 1", n)
	}
}

// TestChainCreatedNotQueuedByMachineLinks: a machine's MACHINE link is not a chain root, so enrollment approval
// queues no connect.chain_created. (A MACHINE link also needs an active signer in the chain, so it cannot root one.)
func TestChainCreatedNotQueuedByMachineLinks(t *testing.T) {
	f := newFixture(t)
	before := chainCreatedRows(t, f) // the harness roots its users through the API, so count the delta
	f.enrollMachine("owner", "gpu-machine-link", "PERSONAL")
	if n := chainCreatedRows(t, f) - before; n != 0 {
		t.Fatalf("chain_created events from enrollment: %d, want 0", n)
	}
}

// TestChainResetQueuesCreatedAfterResetAndGatesReset: a reset queues connect.chain_created for the new root, and,
// when CONNECT_CHAIN_RESET_NOTIFY is on, connect.chain_reset first, so the sequence in the outbox is reset, then
// created. With the flag off, no chain_reset is queued.
func TestChainResetQueuesCreatedAfterResetAndGatesReset(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "enabled", false: "disabled"}[enabled], func(t *testing.T) {
			f := newFixtureOpts(t, nil, func(c *api.Config) { c.ChainResetNotify = enabled })
			root := newRootEnvelope(t, f, "owner")
			fresh := func(m map[string]any) { m["auth_time"] = time.Now().Unix() }
			r := f.callWith("POST", "/api/v1/device-keys/reset", "", map[string]any{"root": root},
				map[string]string{"Authorization": "Bearer " + f.token("owner", fresh)})
			f.expect(r, http.StatusCreated, "reset")
			var created struct {
				ID string `json:"id"`
			}
			mustJSON(t, r.body, &created)

			if n := countOutboxPrefix(t, f, "connect.chain_created:"+created.ID); n != 1 {
				t.Fatalf("chain_created for the new root: %d, want 1", n)
			}
			resetID := "connect.chain_reset:" + created.ID
			if !enabled {
				if n := countOutboxPrefix(t, f, resetID); n != 0 {
					t.Fatalf("chain_reset queued while the flag is off: %d", n)
				}
				return
			}
			if n := countOutboxPrefix(t, f, resetID); n != 1 {
				t.Fatalf("chain_reset for the reset: %d, want 1", n)
			}
			var resetSeq, createdSeq int64
			if err := f.st.Pool().QueryRow(context.Background(), "SELECT seq FROM bridge_outbox WHERE id = $1", resetID).Scan(&resetSeq); err != nil {
				t.Fatal(err)
			}
			if err := f.st.Pool().QueryRow(context.Background(), "SELECT seq FROM bridge_outbox WHERE id LIKE $1", "connect.chain_created:"+created.ID+"%").Scan(&createdSeq); err != nil {
				t.Fatal(err)
			}
			var resetData, createdData []byte
			if err := f.st.Pool().QueryRow(context.Background(), "SELECT payload FROM bridge_outbox WHERE id = $1", resetID).Scan(&resetData); err != nil {
				t.Fatal(err)
			}
			if err := f.st.Pool().QueryRow(context.Background(), "SELECT payload FROM bridge_outbox WHERE id LIKE $1", "connect.chain_created:"+created.ID+"%").Scan(&createdData); err != nil {
				t.Fatal(err)
			}
			var rev, cev struct {
				Data map[string]any `json:"data"`
			}
			mustJSON(t, resetData, &rev)
			mustJSON(t, createdData, &cev)
			assertExactKeys(t, rev.Data, "chainRootKeyId", "reason")
			if rev.Data["reason"] != "reset" {
				t.Fatalf("chain_reset reason %v", rev.Data["reason"])
			}
			if v, ok := rev.Data["chainRootKeyId"].(string); !ok || !strings.HasPrefix(v, "sha256:") || len(v) != 71 {
				t.Fatalf("chain_reset chainRootKeyId %v, want the replaced root as sha256:<64 hex>", rev.Data["chainRootKeyId"])
			}
			assertExactKeys(t, cev.Data, "chainRootKeyId", "deviceLabel", "method")
			if resetSeq >= createdSeq {
				t.Fatalf("chain_reset (seq %d) must be queued before chain_created (seq %d)", resetSeq, createdSeq)
			}
		})
	}
}

// postWithToken sends a JSON POST with an explicit bearer token (the first-use root needs a recent sign-in, which
// the passkey fixture's token does not carry).
func (f *pkFixture) postWithToken(token, path string, body any) (int, []byte) {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodPost, f.ts.URL+path, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

// assertExactKeys fails unless the object has exactly the given members (Portal validates strictly).
func assertExactKeys(t *testing.T, data map[string]any, keys ...string) {
	t.Helper()
	if len(data) != len(keys) {
		t.Fatalf("members %v, want exactly %v", data, keys)
	}
	for _, k := range keys {
		if _, ok := data[k]; !ok {
			t.Fatalf("member %q missing in %v", k, data)
		}
	}
}
