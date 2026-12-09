package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

// phoneRevocation sets up the owner's root with one approved phone, and returns the phone's preview and its template.
func phoneRevocation(t *testing.T) (*fixture, *user, string, []byte, policy.KeyRevocation) {
	t.Helper()
	f := newFixture(t)
	owner := f.users["owner"]
	phoneID, _ := addPhone(t, f, owner)
	pre := f.call("GET", "/api/v1/device-keys/"+phoneID.String()+"/revoke-preview", "owner", nil)
	f.expect(pre, http.StatusOK, "phone preview")
	var doc struct {
		Documents []struct {
			Document policy.KeyRevocation `json:"document"`
		} `json:"documents"`
	}
	mustJSON(t, pre.body, &doc)
	if len(doc.Documents) != 1 {
		t.Fatalf("phone plan has %d documents, want 1", len(doc.Documents))
	}
	return f, owner, phoneID.String(), pre.body, doc.Documents[0].Document
}

// signedEnvelope signs a document with the owner's root and attaches the chain proof from the preview.
func signedEnvelope(t *testing.T, u *user, doc policy.KeyRevocation, chains []policy.ChainProof) json.RawMessage {
	t.Helper()
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	key := policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}
	sig, err := policy.SignEd25519(key, u.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}, Chains: chains}
	raw, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// chainsOf reads the chain proof the preview names.
func chainsOf(t *testing.T, preview []byte) []policy.ChainProof {
	t.Helper()
	var pre struct {
		Chains []policy.ChainProof `json:"chains"`
	}
	mustJSON(t, preview, &pre)
	return pre.Chains
}

// TestRevokeRefusals: each refusal of the signed revocation contract answers 422 with its code, and nothing is revoked.
func TestRevokeRefusals(t *testing.T) {
	f, owner, phoneID, preview, template := phoneRevocation(t)
	chains := chainsOf(t, preview)
	fresh := func() policy.KeyRevocation {
		d := template
		d.IssuedAt = policy.NewTimestamp(time.Now())
		return d
	}
	revoke := func(body map[string]any) response {
		return f.call("POST", "/api/v1/device-keys/"+phoneID+"/revoke", "owner", body)
	}
	cases := []struct {
		name string
		body func() map[string]any
		code string
	}{
		{"no documents", func() map[string]any { return map[string]any{"documents": []any{}} }, "revocation_documents_required"},
		{"duplicate document", func() map[string]any {
			d := signedEnvelope(t, owner, fresh(), chains)
			return map[string]any{"documents": []json.RawMessage{d, d}}
		}, "revocation_document_duplicate"},
		{"position is an older one of the chain", func() map[string]any {
			// An older position (the root alone, position 1). VerifyKeyRevocation refuses it first (the root is not a
			// member there); revocation_position_mismatch backs it up against the stored head.
			rootPayload, err := policy.DecodeBase64URL(owner.rootLink.Payload)
			if err != nil {
				t.Fatal(err)
			}
			d := fresh()
			d.RevokedAtChainSeq = 1
			d.RevokedAtHeadHash = policy.HashBase64URL(rootPayload)
			older := []policy.ChainProof{{Links: []policy.Envelope{owner.rootLink}}}
			return map[string]any{"documents": []json.RawMessage{signedEnvelope(t, owner, d, older)}}
		}, "revocation_document_invalid"},
		{"a proof that does not match its position", func() map[string]any {
			d := fresh()
			d.RevokedAtChainSeq++
			return map[string]any{"documents": []json.RawMessage{signedEnvelope(t, owner, d, chains)}}
		}, "revocation_document_invalid"},
		{"issuedAt outside two minutes", func() map[string]any {
			d := fresh()
			d.IssuedAt = policy.NewTimestamp(time.Now().Add(-10 * time.Minute))
			return map[string]any{"documents": []json.RawMessage{signedEnvelope(t, owner, d, chains)}}
		}, "issued_at_not_recent"},
		{"signature by a key of no chain", func() map[string]any {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := jcs.Marshal(fresh())
			if err != nil {
				t.Fatal(err)
			}
			sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}, priv, payload)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}, Chains: chains}.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"documents": []json.RawMessage{raw}}
		}, "revocation_document_invalid"},
	}
	for _, c := range cases {
		r := revoke(c.body())
		if r.status != http.StatusUnprocessableEntity {
			t.Fatalf("%s: status %d, want 422: %s", c.name, r.status, r.body)
		}
		var p struct {
			Code string `json:"code"`
		}
		mustJSON(t, r.body, &p)
		if p.Code != c.code {
			t.Fatalf("%s: code %q, want %q: %s", c.name, p.Code, c.code, r.body)
		}
	}
	// No refusal revoked the key.
	var revoked bool
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT revoked_at IS NOT NULL FROM user_device_keys WHERE id = $1", phoneID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked {
		t.Fatal("a refused revocation revoked the phone")
	}
}

// TestAdminKeyRevocationNotifiesRosterAdmins: a revoked key of an administrator (now or before) that the current roster
// does not list yet notifies each roster administrator once. The roster is seeded here with both administrators in it.
func TestAdminKeyRevocationNotifiesRosterAdmins(t *testing.T) {
	f, owner, phoneID, preview, template := phoneRevocation(t)
	admin := f.users["admin"]
	ctx := t.Context()

	// A roster version naming the owner and the admin. Its signature is not checked here: the notification reads the
	// roster's administrators and revokedSigners, which decode from the stored payload.
	roster := map[string]any{
		"type": "hsulab.admin-roster/1", "version": 1, "issuedAt": time.Now().UTC().Format(time.RFC3339),
		"admins": []policy.SignerChain{
			{UserID: owner.id.String(), RootKeyID: policy.KeyIDFor(owner.pub)},
			{UserID: admin.id.String(), RootKeyID: policy.KeyIDFor(admin.pub)},
		},
		"revokedSigners": []any{},
	}
	raw, err := json.Marshal(roster)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(map[string]any{"payload": policy.EncodeBase64URL(raw), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool().Exec(ctx,
		"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES (1, 'seeded', $1, now(), $2)",
		envelope, owner.id); err != nil {
		t.Fatal(err)
	}

	chains := chainsOf(t, preview)
	d := template
	d.IssuedAt = policy.NewTimestamp(time.Now())
	r := f.call("POST", "/api/v1/device-keys/"+phoneID+"/revoke", "owner", map[string]any{
		"documents": []json.RawMessage{signedEnvelope(t, owner, d, chains)},
	})
	if r.status != http.StatusOK {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}

	rows, err := f.st.Pool().Query(ctx, "SELECT id, payload::text FROM bridge_outbox WHERE payload::text LIKE '%connect.admin_key_revoked%' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	recipients := map[string]bool{}
	var events int
	for rows.Next() {
		var id, payload string
		if err := rows.Scan(&id, &payload); err != nil {
			t.Fatal(err)
		}
		var ev struct {
			Recipient string         `json:"recipient"`
			Data      map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			t.Fatal(err)
		}
		events++
		recipients[ev.Recipient] = true
		if ev.Data["keyId"] == "" || ev.Data["userId"] != owner.id.String() {
			t.Fatalf("event data %v does not name the revoked key", ev.Data)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if events != 2 || !recipients[owner.id.String()] || !recipients[admin.id.String()] {
		t.Fatalf("admin-key notifications: %d events to %v, want one each to the owner and the admin", events, recipients)
	}
}

// bridgeRecorder is a Portal bridge that answers 200 and keeps what it was sent.
type bridgeRecorder struct {
	paths  []string
	bodies [][]byte
}

func (b *bridgeRecorder) Post(_ context.Context, path string, body []byte) (notifybridge.Response, error) {
	b.paths = append(b.paths, path)
	b.bodies = append(b.bodies, body)
	return notifybridge.Response{Status: http.StatusOK}, nil
}

// TestRevocationPushCarriesSignedDocument: after a signed revocation the bridge sender posts the full revocation set, and
// the phone's item carries its position, its signed envelope and no reason.
func TestRevocationPushCarriesSignedDocument(t *testing.T) {
	f, owner, phoneID, preview, template := phoneRevocation(t)
	d := template
	d.IssuedAt = policy.NewTimestamp(time.Now())
	r := f.call("POST", "/api/v1/device-keys/"+phoneID+"/revoke", "owner", map[string]any{
		"documents": []json.RawMessage{signedEnvelope(t, owner, d, chainsOf(t, preview))},
	})
	if r.status != http.StatusOK {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	bridge := &bridgeRecorder{}
	if wait := adminroster.NewSender(f.st, bridge, slog.Default(), nil).Flush(t.Context()); wait != 0 {
		t.Fatalf("flush waited %v", wait)
	}
	idx := slices.Index(bridge.paths, adminroster.RevocationPath)
	if idx < 0 {
		t.Fatalf("no revocation post: %v", bridge.paths)
	}
	var body adminroster.RevocationBody
	if err := json.Unmarshal(bridge.bodies[idx], &body); err != nil {
		t.Fatal(err)
	}
	var item *adminroster.RevocationItem
	for i := range body.Revocations {
		if body.Revocations[i].UserID == owner.id.String() {
			item = &body.Revocations[i]
		}
	}
	if item == nil {
		t.Fatalf("the phone is not in the revocation set: %s", bridge.bodies[idx])
	}
	if item.ChainSeq != 2 || item.HeadHash == "" || len(item.Envelope) == 0 || item.Reason != "" {
		t.Fatalf("phone item %+v: want chainSeq 2, a head hash, the signed envelope, and no reason", item)
	}
}

// linkDevice links a new CLI key to the chain at seq, signed by signer (a live key of the chain), and returns its row ID,
// public and private key, and the link's payload (the next link's previous hash).
func linkDevice(t *testing.T, f *fixture, u *user, signerPub ed25519.PublicKey, signerPriv ed25519.PrivateKey, seq uint64, prevPayload []byte, label string) (uuid.UUID, ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: seq, PrevHash: policy.HashBase64URL(prevPayload),
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(pub), Type: "ed25519", PublicKey: policy.EncodeBase64URL(pub), Label: label},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: label,
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(signerPub), Type: policy.KeyTypeEd25519, Public: signerPub}, signerPriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	res := f.call("POST", "/api/v1/device-keys", u.name, map[string]any{
		"kind": "CLI", "label": label, "publicKey": policy.EncodeBase64URL(pub), "link": policy.NewEnvelope(payload, sig),
	})
	f.expect(res, http.StatusCreated, "link "+label)
	var body struct {
		ID string `json:"id"`
	}
	mustJSON(t, res.body, &body)
	return uuid.MustParse(body.ID), pub, priv, payload
}

// previewTemplates reads the revoke preview of a key (with alsoRemoveApproved when asked): its templates by key ID, and the
// chain proof the documents attach.
func previewTemplates(t *testing.T, f *fixture, phoneID string, alsoRemove bool) (map[string]policy.KeyRevocation, []policy.ChainProof) {
	t.Helper()
	path := "/api/v1/device-keys/" + phoneID + "/revoke-preview"
	if alsoRemove {
		path += "?alsoRemoveApproved=true"
	}
	r := f.call("GET", path, "owner", nil)
	f.expect(r, http.StatusOK, "preview")
	var pre struct {
		Documents []struct {
			KeyID    string               `json:"keyId"`
			Document policy.KeyRevocation `json:"document"`
		} `json:"documents"`
		Chains []policy.ChainProof `json:"chains"`
	}
	mustJSON(t, r.body, &pre)
	out := map[string]policy.KeyRevocation{}
	for _, d := range pre.Documents {
		out[d.KeyID] = d.Document
	}
	return out, pre.Chains
}

// TestThreeKeyRevocationRefusals: on a chain root -> A -> B (B approved by A), revoking A plainly needs only A's document;
// revoking A with alsoRemoveApproved needs A's and B's. A document for a key the revocation does not revoke is unexpected, and
// a missing one is incomplete.
func TestThreeKeyRevocationRefusals(t *testing.T) {
	f := newFixture(t)
	owner := f.users["owner"]
	rootPayload, err := policy.DecodeBase64URL(owner.rootLink.Payload)
	if err != nil {
		t.Fatal(err)
	}
	idA, pubA, privA, payloadA := linkDevice(t, f, owner, owner.pub, owner.priv, 1, rootPayload, "A")
	idB, _, _, _ := linkDevice(t, f, owner, pubA, privA, 2, payloadA, "B")
	_ = idB

	plain, _ := previewTemplates(t, f, idA.String(), false)
	all, chains := previewTemplates(t, f, idA.String(), true)
	keyA := policy.KeyIDFor(pubA)
	if len(plain) != 1 || len(all) != 2 {
		t.Fatalf("plans: plain %d documents, with approved %d; want 1 and 2", len(plain), len(all))
	}
	docFor := func(keyID string, m map[string]policy.KeyRevocation) json.RawMessage {
		d := m[keyID]
		d.IssuedAt = policy.NewTimestamp(time.Now())
		return signedEnvelope(t, owner, d, chains)
	}
	keyB := ""
	for id := range all {
		if id != keyA {
			keyB = id
		}
	}
	if keyB == "" {
		t.Fatal("the approved device B is not in the plan")
	}

	// Unexpected: A's document is right, and B's is a document for a key the plain revocation does not revoke.
	r := f.call("POST", "/api/v1/device-keys/"+idA.String()+"/revoke", "owner", map[string]any{
		"documents": []json.RawMessage{docFor(keyA, plain), docFor(keyB, all)},
	})
	expectProblem(t, r, http.StatusUnprocessableEntity, "revocation_document_unexpected")

	// Incomplete: alsoRemoveApproved revokes B too, and only A's document is given.
	r = f.call("POST", "/api/v1/device-keys/"+idA.String()+"/revoke", "owner", map[string]any{
		"alsoRemoveApproved": true, "documents": []json.RawMessage{docFor(keyA, all)},
	})
	expectProblem(t, r, http.StatusUnprocessableEntity, "revocation_documents_incomplete")

	// Neither refusal revoked anything.
	var live int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NULL", owner.id).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 3 {
		t.Fatalf("live keys %d after refused revocations, want 3 (root, A, B)", live)
	}
}
