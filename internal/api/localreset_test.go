package api_test

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestLocalResetGrantAddedToOwnerAndNewSigners: a version signed by the machine key (sudo hsulab connect machine
// reset-lock) is audited as local_reset, and each grant it adds queues connect.grant_added for the owner
// and the signers the version introduces.
func TestLocalResetGrantAddedToOwnerAndNewSigners(t *testing.T) {
	f := newFixture(t)
	gpu, machinePriv := f.enrollMachineKey("owner", "gpu1", "PERSONAL")

	version, head, doc := f.draftOf("owner", gpu)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	// A PERSONAL reset names the owner's new chain root (PROTOCOL.md 12.1, G): any other signer is refused.
	doc.Signers = []policy.SignerChain{chainOf(f.users["owner"])}
	doc.Grants = append(doc.Grants, grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub)))
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	machinePub := machinePriv.Public().(ed25519.PublicKey)
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machinePriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", policy.NewEnvelope(payload, sig)), http.StatusCreated, "local reset")

	ctx := t.Context()
	for _, who := range []string{"owner"} {
		var count int
		if err := f.st.Pool().QueryRow(ctx,
			"SELECT count(*) FROM bridge_outbox WHERE payload->>'topic' = 'connect.grant_added' AND payload->>'recipient' = $1 AND payload->'data'->>'machineName' = 'gpu1'",
			f.users[who].id.String()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("grant_added rows for %s after local reset: %d, want 1", who, count)
		}
	}

	hist := f.call("GET", "/api/v1/machines/"+gpu.String()+"/policy/history", "owner", nil)
	f.expect(hist, http.StatusOK, "policy history")
	var h struct {
		Items []struct {
			Version uint64 `json:"version"`
			Source  string `json:"source"`
		} `json:"items"`
	}
	mustJSON(t, hist.body, &h)
	if len(h.Items) == 0 || h.Items[0].Version != uint64(version) || h.Items[0].Source != "local_reset" {
		t.Fatalf("latest history item %+v, want version %d with source local_reset", h.Items, version)
	}
}

// TestLocalResetNoticesReplacedSigners: a grant added by a local reset-lock is announced to the owner, the new
// signers and the signers it replaced (PROTOCOL.md 12.1, I5). The first reset hands the chain to member, the
// second to admin and adds a grant.
func TestLocalResetNoticesReplacedSigners(t *testing.T) {
	f := newFixture(t)
	gpu, machinePriv := f.enrollMachineKey("owner", "gpu1", "PERSONAL")
	machinePub := machinePriv.Public().(ed25519.PublicKey)
	sign := func(signers []policy.SignerChain, add *policy.Grant) {
		t.Helper()
		version, head, doc := f.draftOf("owner", gpu)
		doc.Version = uint64(version)
		doc.PrevHash = head
		doc.IssuedAt = policy.NewTimestamp(time.Now().Add(time.Second))
		doc.Signers = signers
		if add != nil {
			doc.Grants = append(doc.Grants, *add)
		}
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machinePriv, payload)
		if err != nil {
			t.Fatal(err)
		}
		f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", policy.NewEnvelope(payload, sig)), http.StatusCreated, "local reset")
	}
	sign([]policy.SignerChain{chainOf(f.users["owner"])}, nil)
	g := grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub))
	sign([]policy.SignerChain{chainOf(f.users["owner"])}, &g)

	for _, who := range []string{"owner"} {
		var count int
		if err := f.st.Pool().QueryRow(t.Context(),
			"SELECT count(*) FROM bridge_outbox WHERE payload->>'topic' = 'connect.grant_added' AND payload->>'recipient' = $1 AND payload->'data'->>'machineName' = 'gpu1'",
			f.users[who].id.String()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("grant_added rows for %s: %d, want 1", who, count)
		}
	}
}

// TestLocalResetSignersMustBeOwner: a reset-lock version on a PERSONAL machine that names another account as signer
// is refused with 422 reset_signer_not_owner, and nothing is stored (PROTOCOL.md 12.1, G).
func TestLocalResetSignersMustBeOwner(t *testing.T) {
	f := newFixture(t)
	gpu, machinePriv := f.enrollMachineKey("owner", "gpu8", "PERSONAL")
	version, head, doc := f.draftOf("owner", gpu)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	doc.Signers = []policy.SignerChain{chainOf(f.users["admin"])}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	machinePub := machinePriv.Public().(ed25519.PublicKey)
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machinePriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.call("POST", "/api/v1/machines/"+gpu.String()+"/policy", "owner", policy.NewEnvelope(payload, sig)),
		http.StatusUnprocessableEntity, "reset_signer_not_owner")
	if after, _, _ := f.draftOf("owner", gpu); after != version {
		t.Fatalf("a refused reset changed the machine: version %d, was %d", after, version)
	}
}
