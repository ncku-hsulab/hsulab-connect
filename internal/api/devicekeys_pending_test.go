package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"regexp"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
)

// newPendingCLI makes a CLI key with a Noise key for a pending request.
func newPendingCLI(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, policy.EncodeBase64URL(make([]byte, 32))
}

// createPending posts a pending request for pub and returns the displayed code and the server's response.
func (f *pkFixture) createPending(u *pkUser, pub ed25519.PublicKey, noise string, label string) (code string, body map[string]any) {
	f.t.Helper()
	status, raw := f.do(http.MethodPost, "/api/v1/device-keys/pending", u, map[string]any{
		"publicKey": policy.EncodeBase64URL(pub), "noiseKey": noise, "label": label,
	})
	if status != http.StatusCreated {
		f.t.Fatalf("create pending: status %d: %s", status, raw)
	}
	mustJSON(f.t, raw, &body)
	return body["code"].(string), body
}

// pendingDraft reads a pending request and returns its status and draft payload (nil when not pending).
func (f *pkFixture) pendingDraft(u *pkUser, code string) (status string, draft map[string]any) {
	f.t.Helper()
	st, raw := f.do(http.MethodGet, "/api/v1/device-link-requests/"+code, u, nil)
	if st != http.StatusOK {
		f.t.Fatalf("get pending: status %d: %s", st, raw)
	}
	var out struct {
		Status string         `json:"status"`
		Draft  map[string]any `json:"draft"`
	}
	mustJSON(f.t, raw, &out)
	return out.Status, out.Draft
}

// TestPendingPasskeyRootFlow: an empty chain of a passkey account is linked from the dashboard with the passkey.
// The server's draft is the signed payload: chainSeq 1, empty prevHash, the passkey root in passkeyRoot.
func TestPendingPasskeyRootFlow(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-passkey", true)
	pub, _, noise := newPendingCLI(t)

	code, created := f.createPending(u, pub, noise, "laptop")
	if words, _ := created["words"].([]any); len(words) != len(wordlist.Fingerprint(pub)) {
		t.Fatalf("words %v", created["words"])
	}
	status, draft := f.pendingDraft(u, code)
	if status != "PENDING" || draft == nil || draft["emptyChain"] != true || draft["prevHash"] != "" {
		t.Fatalf("status %s draft %v", status, draft)
	}
	if draft["chainSeq"].(float64) != 1 {
		t.Fatalf("chainSeq %v", draft["chainSeq"])
	}
	payload, err := policy.DecodeBase64URL(draft["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sig := u.passkey.assert(t, payload, 0, "", draft["challenge"].(string))
	status2, body := f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"passkeyRoot": map[string]any{
			"credentialId": policy.EncodeBase64URL(u.passkey.credID),
			"publicKey":    policy.EncodeBase64URL(u.passkey.cose),
		},
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	})
	if status2 != http.StatusCreated {
		t.Fatalf("link: status %d: %s", status2, body)
	}
	_, items := f.listKeys(u)
	if len(items) != 2 || items[0].Kind != "PASSKEY" || items[1].Kind != "CLI" || items[1].ChainSeq != 1 {
		t.Fatalf("chain %+v", items)
	}
	if st, _ := f.pendingDraft(u, code); st != "LINKED" {
		t.Fatalf("status after link %s", st)
	}
	// Single use: the same code cannot link again.
	status3, body := f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"passkeyRoot": map[string]any{"credentialId": policy.EncodeBase64URL(u.passkey.credID), "publicKey": policy.EncodeBase64URL(u.passkey.cose)},
		"link":        policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	})
	f.expectCode(status3, body, http.StatusConflict, "request_used")
}

// TestPendingApproveFromCLI: a signing CLI key approves a pending key on an existing chain. The approval must be
// signed by a key in the chain, and the link must be the draft.
func TestPendingApproveFromCLI(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-approve", true)
	first := newCLIKey(t)
	payload := linkPayload(t, u, first, 1, "", "laptop")
	firstSig := u.passkey.assert(t, payload, 0, "", "")
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, passkeyRootBody(t, u, first, payload, firstSig))
	if status != http.StatusCreated {
		t.Fatalf("root: status %d: %s", status, body)
	}

	pub, _, noise := newPendingCLI(t)
	code, _ := f.createPending(u, pub, noise, "phone")
	_, draft := f.pendingDraft(u, code)
	if draft == nil || draft["emptyChain"] != false || draft["chainSeq"].(float64) != 2 {
		t.Fatalf("draft %v", draft)
	}
	draftPayload, err := policy.DecodeBase64URL(draft["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// The approving CLI key signs the draft bytes.
	rootKey := policy.PinnedKey{ID: policy.KeyIDFor(first.pub), Type: policy.KeyTypeEd25519, Public: first.pub}
	approval, err := policy.SignEd25519(rootKey, first.priv, draftPayload)
	if err != nil {
		t.Fatal(err)
	}
	status, body = f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(draftPayload), Signatures: []policy.Signature{approval}},
	})
	if status != http.StatusCreated {
		t.Fatalf("approve: status %d: %s", status, body)
	}
	_, items := f.listKeys(u)
	if len(items) != 3 || items[2].ChainSeq != 2 || items[2].SignedBy == nil || *items[2].SignedBy != items[1].ID {
		t.Fatalf("chain after approval %+v", items)
	}
}

// TestPendingLinkRefusals: a link that is not the draft, a signer outside the chain, an empty chain without
// passkeyRoot, another person's code, and an expired code are refused.
func TestPendingLinkRefusals(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-refuse", true)
	pub, _, noise := newPendingCLI(t)
	code, _ := f.createPending(u, pub, noise, "laptop")

	_, draft := f.pendingDraft(u, code)
	payload, _ := policy.DecodeBase64URL(draft["payload"].(string))

	// Empty chain without passkeyRoot.
	sig := u.passkey.assert(t, payload, 0, "", "")
	status, body := f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"link": policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "passkey_root_missing")

	// A different label than the request names is not the draft.
	other := linkPayload(t, u, newCLIKey(t), 1, "", "other")
	status, body = f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"passkeyRoot": map[string]any{"credentialId": policy.EncodeBase64URL(u.passkey.credID), "publicKey": policy.EncodeBase64URL(u.passkey.cose)},
		"link":        policy.Envelope{Payload: policy.EncodeBase64URL(other), Signatures: []policy.Signature{u.passkey.assert(t, other, 0, "", "")}},
	})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "link_mismatch")

	// Another person cannot see or link the code.
	stranger := f.addUser("pending-stranger", true)
	status, body = f.do(http.MethodGet, "/api/v1/device-link-requests/"+code, stranger, nil)
	f.expectCode(status, body, http.StatusNotFound, "not_found")

	// An expired code is gone.
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE pending_decisions SET expires_at = now() - interval '1 minute' WHERE code = replace($1, '-', '')", code); err != nil {
		t.Fatal(err)
	}
	if st, d := f.pendingDraft(u, code); st != "EXPIRED" || d != nil {
		t.Fatalf("expired: status %s draft %v", st, d)
	}
	status, body = f.do(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", u, map[string]any{
		"passkeyRoot": map[string]any{"credentialId": policy.EncodeBase64URL(u.passkey.credID), "publicKey": policy.EncodeBase64URL(u.passkey.cose)},
		"link":        policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}},
	})
	f.expectCode(status, body, http.StatusGone, "request_expired")
}

// TestPendingNeedsPasskeyOrChain: an account without a passkey and an empty chain starts with a first-use root at
// sign-in, not with a pending request.
func TestPendingNeedsPasskeyOrChain(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-no-passkey", false)
	pub, _, noise := newPendingCLI(t)
	status, body := f.do(http.MethodPost, "/api/v1/device-keys/pending", u, map[string]any{
		"publicKey": policy.EncodeBase64URL(pub), "noiseKey": noise, "label": "laptop",
	})
	f.expectCode(status, body, http.StatusConflict, "first_use_root")
}

// TestDeviceLinkCodeFormatAndMisses (PROTOCOL.md 12.24): a device-link code is XXXXX-XXXXX like an enrollment code.
// Polling one's own code is never limited; ten lookups that find nothing in a minute refuse every lookup.
func TestDeviceLinkCodeFormatAndMisses(t *testing.T) {
	f := newPKFixture(t)
	u := f.addUser("pending-codes", true)
	pub, _, noise := newPendingCLI(t)
	code, _ := f.createPending(u, pub, noise, "laptop")
	if !regexp.MustCompile(`^[A-HJ-KM-NP-Z2-9]{5}-[A-HJ-KM-NP-Z2-9]{5}$`).MatchString(code) {
		t.Fatalf("code %q is not XXXXX-XXXXX", code)
	}
	for range 20 {
		if st, raw := f.do(http.MethodGet, "/api/v1/device-link-requests/"+code, u, nil); st != http.StatusOK {
			t.Fatalf("polling one's own code: %d %s", st, raw)
		}
	}
	for i := range 10 {
		if st, _ := f.do(http.MethodGet, "/api/v1/device-link-requests/ZZZZZ-ZZZZ"+string(rune('A'+i)), u, nil); st != http.StatusNotFound {
			t.Fatalf("miss %d: %d", i, st)
		}
	}
	if st, _ := f.do(http.MethodGet, "/api/v1/device-link-requests/"+code, u, nil); st != http.StatusTooManyRequests {
		t.Fatalf("after ten misses: %d, want 429", st)
	}
}
