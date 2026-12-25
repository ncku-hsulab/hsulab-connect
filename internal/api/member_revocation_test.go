package api_test

import (
	"crypto/ed25519"
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// signRevocations signs the documents of a preview with u's chain root and adds options.
func signRevocations(t *testing.T, u *user, preview []byte, options map[string]any) map[string]any {
	t.Helper()
	return revocationRequest(t, preview, options, func(payload []byte) policy.Signature {
		sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}, u.priv, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	})
}

// TestRevocationOfAnotherMembersKey (PROTOCOL.md 12.35, rule 5): a link proves no possession of the new key, and one
// computer may use a key for two accounts, so a member can list a key of someone else. Revoking it ends the key in that
// member's chain only: the other member's grants stay, and the key still signs their rules and revocations. The member
// here is an administrator, whose chain is pinned in more places than any other.
func TestRevocationOfAnotherMembersKey(t *testing.T) {
	f := newFixture(t)
	owner, admin := f.users["owner"], f.users["admin"]
	desk, deskKey := f.enrollMachineKey("owner", "desk", "PERSONAL")
	share := func() response {
		return f.uploadPolicy("owner", desk, "owner", func(d *policy.MachinePolicy) {
			d.Grants = append(d.Grants, grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub)))
		})
	}
	f.expect(share(), http.StatusCreated, "share the desk")
	liveGrants := func() (n int) {
		t.Helper()
		if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM machine_grants WHERE machine_id=$1 AND revoked_at IS NULL", desk).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for label, pub := range map[string]ed25519.PublicKey{"their computer": owner.pub, "their machine": deskKey.Public().(ed25519.PublicKey)} {
		seq, head := chainHead(t, f, admin.id)
		payload := linkPayload(t, &pkUser{id: admin.id}, cliKey{pub: pub}, seq, policy.HashBase64URL(head), label)
		sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(admin.pub), Type: policy.KeyTypeEd25519, Public: admin.pub}, admin.priv, payload)
		if err != nil {
			t.Fatal(err)
		}
		r := f.call(http.MethodPost, "/api/v1/device-keys", "admin", map[string]any{
			"kind": "CLI", "label": label, "publicKey": policy.EncodeBase64URL(pub), "link": policy.NewEnvelope(payload, sig),
		})
		f.expect(r, http.StatusCreated, "list "+label)
		var key struct {
			ID string `json:"id"`
		}
		mustJSON(t, r.body, &key)

		// What the owner signed with the key is not the administrator's to see or to end.
		preview := f.call(http.MethodGet, "/api/v1/device-keys/"+key.ID+"/revoke-preview", "admin", nil)
		f.expect(preview, http.StatusOK, "preview "+label)
		var plan struct {
			Grants []any `json:"grants"`
		}
		mustJSON(t, preview.body, &plan)
		var signed struct {
			Items []any `json:"items"`
		}
		mustJSON(t, f.call(http.MethodGet, "/api/v1/device-keys/"+key.ID+"/grants", "admin", nil).body, &signed)
		if len(plan.Grants)+len(signed.Items) != 0 {
			t.Fatalf("%s: the administrator sees the owner's grants: %v %v", label, plan.Grants, signed.Items)
		}
		f.expect(f.call(http.MethodPost, "/api/v1/device-keys/"+key.ID+"/revoke", "admin",
			signRevocations(t, admin, preview.body, map[string]any{"alsoRevokeGrants": true})), http.StatusOK, "revoke "+label)

		rows, err := f.st.Queries().ListActiveAccessChanges(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		last := rows[len(rows)-1]
		if last.KeyID.String != policy.KeyIDFor(pub) || last.UserID.UUID != admin.id {
			t.Fatalf("%s: the change names %s of %s", label, last.KeyID.String, last.UserID.UUID)
		}
	}

	if n := liveGrants(); n != 1 {
		t.Fatalf("%d live grants, want the owner's one", n)
	}
	f.expect(share(), http.StatusCreated, "the owner's key signs rules")
	seq, head := chainHead(t, f, owner.id)
	phone, _, _, _ := linkDevice(t, f, owner, owner.pub, owner.priv, seq, head, "phone")
	phoneID := phone.String()
	preview := f.call(http.MethodGet, "/api/v1/device-keys/"+phoneID+"/revoke-preview", "owner", nil)
	f.expect(preview, http.StatusOK, "preview the phone")
	f.expect(f.call(http.MethodPost, "/api/v1/device-keys/"+phoneID+"/revoke", "owner", signRevocations(t, owner, preview.body, nil)),
		http.StatusOK, "the owner's key signs a revocation")

	// The owner's own revocation of the key ends what the owner signed with it.
	rows, err := f.st.Queries().ListDeviceKeysForUser(t.Context(), owner.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.InTx(t.Context(), func(q *db.Queries) error {
		_, _, err := devicechain.RevokeKey(t.Context(), q, owner.id, rows[0], rows, devicechain.RevokeOptions{Reason: "directory", AlsoRevokeGrants: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := liveGrants(); n != 0 {
		t.Fatalf("%d live grants after the owner revoked the key with its grants", n)
	}
	if r := share(); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("a key its owner revoked signed rules: %d %s", r.status, r.body)
	}
}
