package api_test

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestLocalResetMovesMachineToNewOwner: a machine-key reset that hands a PERSONAL machine to another member updates the
// machine's owner in the same step, audits the change, and needs no acceptance (the machine's root is the anchor).
func TestLocalResetMovesMachineToNewOwner(t *testing.T) {
	f := newFixture(t)
	gpu, machinePriv := f.enrollMachineKey("owner", "gpu1", "PERSONAL")
	version, head, doc := f.draftOf("owner", gpu)
	newOwner := f.users["grantee"].id.String()

	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	doc.OwnerUserID = newOwner
	doc.Signers = []policy.SignerChain{chainOf(f.users["grantee"])}
	doc.AuthorityChange = &policy.AuthorityChange{To: policy.Authority{Type: "user", UserID: newOwner}}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	machinePub := machinePriv.Public().(ed25519.PublicKey)
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machinePriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", policy.NewEnvelope(payload, sig)), http.StatusCreated, "reset to new owner")

	var owner, kind string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT owner_user_id::text, kind FROM machines WHERE id = $1", gpu).Scan(&owner, &kind); err != nil {
		t.Fatal(err)
	}
	if owner != newOwner || kind != "PERSONAL" {
		t.Fatalf("machine after reset: owner %s kind %s, want %s PERSONAL", owner, kind, newOwner)
	}
	var audited int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'machine.authority_changed' AND machine_id = $1", gpu).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Fatalf("authority_changed audit rows: %d, want 1", audited)
	}
}

// TestLocalResetToNewOwnerNeedsTheirChain: a reset that names the old owner's chain as the signer for a new owner is refused.
func TestLocalResetToNewOwnerNeedsTheirChain(t *testing.T) {
	f := newFixture(t)
	gpu, machinePriv := f.enrollMachineKey("owner", "gpu1", "PERSONAL")
	version, head, doc := f.draftOf("owner", gpu)
	newOwner := f.users["grantee"].id.String()

	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	doc.OwnerUserID = newOwner
	doc.Signers = []policy.SignerChain{chainOf(f.users["owner"])}
	doc.AuthorityChange = &policy.AuthorityChange{To: policy.Authority{Type: "user", UserID: newOwner}}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	machinePub := machinePriv.Public().(ed25519.PublicKey)
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machinePriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", policy.NewEnvelope(payload, sig)), http.StatusUnprocessableEntity, "reset naming the old owner for a new owner")
}
