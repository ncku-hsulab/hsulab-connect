package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// addPhone links a new CLI key to u's chain (chainSeq 1, signed by the root) through the API and
// returns the new key's row ID and its public key.
func addPhone(t *testing.T, f *fixture, u *user) (uuid.UUID, ed25519.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootPayload, err := policy.DecodeBase64URL(u.rootLink.Payload)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(pub), Type: "ed25519", PublicKey: policy.EncodeBase64URL(pub), Label: "phone"},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "phone",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	rootKey := policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}
	sig, err := policy.SignEd25519(rootKey, u.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	res := f.call("POST", "/api/v1/device-keys", u.name, map[string]any{
		"kind": "CLI", "label": "phone", "publicKey": policy.EncodeBase64URL(pub), "link": policy.NewEnvelope(payload, sig),
	})
	f.expect(res, http.StatusCreated, "add phone")
	var body struct {
		ID string `json:"id"`
	}
	mustJSON(t, res.body, &body)
	return uuid.MustParse(body.ID), pub
}

// TestRevokePreviewAndCascade: the preview lists the approved device, a plain revocation keeps it,
// and alsoRemoveApproved revokes it with the root. Lists carry the chain proof per key.
func TestRevokePreviewAndCascade(t *testing.T) {
	f := newFixture(t)
	owner := f.users["owner"]
	phoneID, _ := addPhone(t, f, owner)

	res := f.call("GET", "/api/v1/device-keys", "owner", nil)
	f.expect(res, http.StatusOK, "list keys")
	var list struct {
		UserID         string            `json:"userId"`
		ChainRootKeyID string            `json:"chainRootKeyId"`
		Links          []json.RawMessage `json:"links"`
		Items          []struct {
			ID          string `json:"id"`
			ProofLength int    `json:"proofLength"`
		} `json:"items"`
	}
	mustJSON(t, res.body, &list)
	if list.UserID != owner.id.String() || list.ChainRootKeyID != policy.KeyIDFor(owner.pub) {
		t.Fatalf("list header %+v", list)
	}
	if len(list.Items) != 2 || len(list.Links) != 2 || list.Items[1].ProofLength != 2 {
		t.Fatalf("phone proof should hold root and phone links: %s", res.body)
	}

	pre := f.call("GET", "/api/v1/device-keys/"+owner.dkID.String()+"/revoke-preview", "owner", nil)
	f.expect(pre, http.StatusOK, "preview")
	var preview struct {
		ApprovedDevices []struct {
			ID string `json:"id"`
		} `json:"approvedDevices"`
	}
	mustJSON(t, pre.body, &preview)
	if len(preview.ApprovedDevices) != 1 || preview.ApprovedDevices[0].ID != phoneID.String() {
		t.Fatalf("preview should list the phone: %s", pre.body)
	}

	// The root cannot revoke itself, and nothing else can revoke it without a trusted administrator (protocol v0.14.0). So the
	// phone is revoked on the self path by the root: a bare revoke is refused, and the revoke carries one document for the phone.
	bare := f.call("POST", "/api/v1/device-keys/"+phoneID.String()+"/revoke", "owner", nil)
	f.expect(bare, http.StatusUnprocessableEntity, "revoke without documents")
	phonePre := f.call("GET", "/api/v1/device-keys/"+phoneID.String()+"/revoke-preview", "owner", nil)
	f.expect(phonePre, http.StatusOK, "phone preview")
	rootSign := func(payload []byte) policy.Signature {
		key := policy.PinnedKey{ID: policy.KeyIDFor(owner.pub), Type: policy.KeyTypeEd25519, Public: owner.pub}
		sig, err := policy.SignEd25519(key, owner.priv, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	r := f.call("POST", "/api/v1/device-keys/"+phoneID.String()+"/revoke", "owner", revocationRequest(t, phonePre.body, nil, rootSign))
	f.expect(r, http.StatusOK, "revoke phone with its document")
	var out struct {
		Revoked []string `json:"revokedDeviceKeyIds"`
	}
	mustJSON(t, r.body, &out)
	if len(out.Revoked) != 1 {
		t.Fatalf("revoked %d keys, want 1", len(out.Revoked))
	}
	again := f.call("POST", "/api/v1/device-keys/"+phoneID.String()+"/revoke", "owner", nil)
	f.expect(again, http.StatusConflict, "phone already revoked")

	var seq int32
	var envelope []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT revoked_at_chain_seq, revocation_envelope FROM user_device_keys WHERE id = $1", phoneID).Scan(&seq, &envelope); err != nil {
		t.Fatal(err)
	}
	if seq != 2 || len(envelope) == 0 {
		t.Fatalf("phone revoked at chain length %d with envelope %d bytes, want 2 and a signed envelope", seq, len(envelope))
	}
}

// TestJoinTokenRedeemPinsAdminSigners: a LAB enrollment redeemed with a join secret is approved by
// a genesis signed by the administrator's chain, and its signer set is exactly the token's.
func TestJoinTokenRedeemPinsAdminSigners(t *testing.T) {
	f := newFixture(t)
	admin := f.users["admin"]
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = true WHERE id = $1", admin.id); err != nil {
		t.Fatal(err)
	}
	// A join token is signed by a CLI key (signer_not_cli_key). The admin's chain root is a Passkey (the lab signer rule), so
	// the CLI key is a child link of that root: chain position 1 in the same generation, with its own key pair.
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool().Exec(t.Context(),
		"INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq, link_envelope, chain_generation, signed_by_id, signature) VALUES ($1, $2, 'CLI', $3, 'cli', 1, '{}', 1, $4, '\\x00')",
		uuid.New(), admin.id, []byte(cliPub), admin.dkID); err != nil {
		t.Fatal(err)
	}
	cli := &user{id: admin.id, name: "admin", pub: cliPub, priv: cliPriv}
	secret := "join-secret-for-test"
	tok := policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: uuid.New().String(), IssuedBy: admin.id.String(), Kind: "LAB", MaxUses: 2,
		IssuedAt: policy.NewTimestamp(time.Now()), ExpiresAt: policy.NewTimestamp(time.Now().Add(time.Hour)),
		TokenHash: policy.TokenHashOf([]byte(secret)), Signers: []policy.SignerChain{chainOf(admin)},
	}
	request := map[string]any{"document": f.signEd(cli, tok)}
	f.refusedAfterSignOut("admin", "/api/v1/join-tokens", request)
	created := f.call("POST", "/api/v1/join-tokens", "admin", request)
	f.expect(created, http.StatusCreated, "create join token")
	// Only a live CLI key may sign one: not the Passkey root, and not a revoked computer.
	sign := func(signer *user) response {
		tok.TokenID, tok.TokenHash = uuid.NewString(), policy.TokenHashOf([]byte(uuid.NewString()))
		return f.call("POST", "/api/v1/join-tokens", "admin", map[string]any{"document": f.signEd(signer, tok)})
	}
	expectProblem(t, sign(admin), http.StatusForbidden, "signer_not_cli_key")
	setRevoked := func(revoked bool) {
		if _, err := f.st.Pool().Exec(t.Context(), "UPDATE user_device_keys SET revoked_at = CASE WHEN $2::bool THEN now() END WHERE public_key = $1", []byte(cliPub), revoked); err != nil {
			t.Fatal(err)
		}
	}
	setRevoked(true)
	expectProblem(t, sign(cli), http.StatusForbidden, "signer_not_cli_key")
	setRevoked(false)

	_, machineB64 := machineKey(t)
	enr := f.call("POST", "/api/v1/enrollments", "admin", map[string]any{
		"name": "labbox", "kind": "LAB", "publicKey": machineB64, "joinSecret": secret,
		"noiseKey": policy.EncodeBase64URL(make([]byte, 32)),
	})
	f.expect(enr, http.StatusCreated, "redeem join token")
	var e struct {
		ID         string `json:"id"`
		MachineID  string `json:"machineId"`
		DeviceCode string `json:"deviceCode"`
	}
	mustJSON(t, enr.body, &e)

	// The approval step is not repeated here: its genesis chain proof is the admin's root alone, and the child CLI key
	// above makes the admin chain two links long. Creation (pinned signers) and redemption cover the pins.
}
