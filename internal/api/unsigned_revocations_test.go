package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestLegacyRevocationCatchUp: a legacy revocation (no signed document) is listed with a document template and the chain
// proofs; an administrator attaches a signed document; the row then carries the document and drops off the list. A
// document at another position is refused.
func TestLegacyRevocationCatchUp(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	rosterRoot(t, f, alice)
	rosterRoot(t, f, bob)
	setAdmins(t, f, alice, bob)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, rosterDraft(t, f, alice, alice, bob))}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	// Bob's chain is a legacy revocation: it has no document.
	if err := f.st.InTx(t.Context(), func(q *db.Queries) error {
		_, _, err := devicechain.RevokeChain(t.Context(), q, alice.id, bob.id, devicechain.RevokeOptions{UnsignedReason: "legacy"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var bobRoot []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT public_key FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL ORDER BY chain_seq LIMIT 1", bob.id).Scan(&bobRoot); err != nil {
		t.Fatal(err)
	}
	keyID := policy.KeyIDFor(bobRoot)

	type listed struct {
		UserID   string               `json:"userId"`
		KeyID    string               `json:"keyId"`
		Document policy.KeyRevocation `json:"document"`
		Chains   []policy.ChainProof  `json:"chains"`
	}
	find := func() (listed, bool) {
		status, body := f.do(http.MethodGet, "/api/v1/admin-roster", alice, nil)
		if status != http.StatusOK {
			t.Fatalf("GET admin-roster: %d %s", status, body)
		}
		var got struct {
			Unsigned []listed `json:"unsignedRevocations"`
		}
		mustJSON(t, body, &got)
		for _, l := range got.Unsigned {
			if l.KeyID == keyID {
				return l, true
			}
		}
		return listed{}, false
	}
	entry, ok := find()
	if !ok {
		t.Fatalf("the legacy revocation of %s is not listed", keyID)
	}
	if len(entry.Chains) < 2 || entry.Document.KeyID != keyID || entry.Document.RevokedAtChainSeq == 0 {
		t.Fatalf("template %+v with %d chain proofs: want the position, the revoked generation and the admin's chain", entry.Document, len(entry.Chains))
	}

	// sign builds an administrator's document for doc: the payload is signed with alice's Passkey and her chain proofs.
	sign := func(doc policy.KeyRevocation) map[string]any {
		doc.IssuedAt = policy.NewTimestamp(time.Now())
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{alice.passkey.assert(t, payload, 0, "", "")}, Chains: entry.Chains}
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		mustJSON(t, raw, &out)
		return map[string]any{"document": out}
	}

	// A document at another position is refused.
	wrong := entry.Document
	wrong.RevokedAtChainSeq++
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster/unsigned-revocations/"+keyID, alice, sign(wrong)); status != http.StatusUnprocessableEntity {
		t.Fatalf("wrong position: %d %s, want 422", status, body)
	}
	// The document at the row's position is attached.
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster/unsigned-revocations/"+keyID, alice, sign(entry.Document)); status != http.StatusCreated {
		t.Fatalf("attach: %d %s, want 201", status, body)
	}
	if _, still := find(); still {
		t.Fatal("the revocation is still listed as unsigned after its document was attached")
	}
	var envelopeSet bool
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT revocation_envelope IS NOT NULL AND revocation_unsigned_reason IS NULL FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL", bob.id).Scan(&envelopeSet); err != nil || !envelopeSet {
		t.Fatalf("row after attach: envelope set %v, err %v", envelopeSet, err)
	}
	// Attaching again is refused: the row is no longer unsigned.
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster/unsigned-revocations/"+keyID, alice, sign(entry.Document)); status != http.StatusNotFound {
		t.Fatalf("second attach: %d %s, want 404", status, body)
	}
}

// TestRosterCosignIgnoresFreshness: the two-minute freshness rule applies to the first signature of a version. A
// co-signature of a pending version (the identical payload) is accepted however late it comes (within the pending
// window); a first signature made from a draft older than two minutes is refused.
func TestRosterCosignIgnoresFreshness(t *testing.T) {
	clock := time.Now()
	f := newPKFixtureOpts(t, func(c *api.Config) { c.Now = func() time.Time { return clock } })
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	carol := f.addUser("carol", true)
	for _, u := range []*pkUser{alice, bob, carol} {
		rosterRoot(t, f, u)
	}
	setAdmins(t, f, alice, bob, carol)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, rosterDraft(t, f, alice, alice, bob, carol))}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	// Version 2 (drops carol): alice's first signature is pending.
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, rosterDraft(t, f, alice, alice, bob))}); status != http.StatusAccepted {
		t.Fatalf("first signature: %d %s, want 202", status, body)
	}
	// Bob co-signs three minutes later, with the identical payload: accepted.
	clock = clock.Add(3 * time.Minute)
	status, body := f.do(http.MethodGet, "/api/v1/admin-roster", bob, nil)
	var listed struct {
		Pending map[string]json.RawMessage `json:"pending"`
	}
	mustJSON(t, body, &listed)
	if status != http.StatusOK || listed.Pending == nil {
		t.Fatalf("GET: %d %s", status, body)
	}
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", bob, map[string]any{"envelope": signRoster(t, bob, listed.Pending)}); status != http.StatusCreated {
		t.Fatalf("late co-signature: %d %s, want 201", status, body)
	}
	// A first signature from a draft built more than two minutes ago is refused (version 3 re-adds carol).
	stale := rosterDraft(t, f, alice, alice, bob, carol)
	clock = clock.Add(3 * time.Minute)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, stale)}); status < 400 || status >= 500 {
		t.Fatalf("stale first signature: %d %s, want a 4xx refusal", status, body)
	}
}
