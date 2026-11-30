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
		UserID         string `json:"userId"`
		ChainRootKeyID string `json:"chainRootKeyId"`
		Items          []struct {
			ID    string            `json:"id"`
			Links []json.RawMessage `json:"links"`
		} `json:"items"`
	}
	mustJSON(t, res.body, &list)
	if list.UserID != owner.id.String() || list.ChainRootKeyID != policy.KeyIDFor(owner.pub) {
		t.Fatalf("list header %+v", list)
	}
	if len(list.Items) != 2 || len(list.Items[1].Links) != 2 {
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

	// Revoking the root with alsoRemoveApproved cascades to the phone.
	r := f.call("POST", "/api/v1/device-keys/"+owner.dkID.String()+"/revoke", "owner", map[string]any{"alsoRemoveApproved": true})
	f.expect(r, http.StatusOK, "revoke with cascade")
	var out struct {
		Revoked []string `json:"revokedDeviceKeyIds"`
	}
	mustJSON(t, r.body, &out)
	if len(out.Revoked) != 2 {
		t.Fatalf("cascade revoked %d keys, want 2", len(out.Revoked))
	}
	again := f.call("POST", "/api/v1/device-keys/"+phoneID.String()+"/revoke", "owner", nil)
	f.expect(again, http.StatusConflict, "phone already revoked")

	var seq int32
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT revoked_at_chain_seq FROM user_device_keys WHERE id = $1", owner.dkID).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	if seq != 2 {
		t.Fatalf("root revoked at chain length %d, want 2", seq)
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
	secret := "join-secret-for-test"
	tok := policy.JoinToken{
		Type: policy.TypeLabJoin, TokenID: uuid.New().String(), IssuedBy: admin.id.String(), Kind: "LAB", MaxUses: 2,
		IssuedAt: policy.NewTimestamp(time.Now()), ExpiresAt: policy.NewTimestamp(time.Now().Add(time.Hour)),
		TokenHash: policy.TokenHashOf([]byte(secret)), Signers: []policy.SignerChain{chainOf(admin)},
	}
	created := f.call("POST", "/api/v1/join-tokens", "admin", map[string]any{"document": f.signEd(admin, tok)})
	f.expect(created, http.StatusCreated, "create join token")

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

	genesis := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: e.MachineID, MachineKeyID: keyIDOfB64(t, machineB64), NoiseKeyID: testNoiseKeyID,
		OwnerUserID: admin.id.String(),
		Version:     1, Kind: "LAB", Signers: []policy.SignerChain{chainOf(admin)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
	ap := f.call("POST", "/api/v1/enrollments/"+e.ID+"/approve", "admin", map[string]any{
		"deviceCode": e.DeviceCode,
		"approval":   f.approvalFor(admin, genesis, f.machineLinkDoc("admin", machineB64, policy.EncodeBase64URL(make([]byte, 32)), "labbox")),
	})
	f.expect(ap, http.StatusCreated, "approve with admin genesis")
}
