package devicechain

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestProofLengths: a key's proof is the chain up to its entry, extended to the revocation position of every revoked
// key that signed a link inside it (the verifier refuses a proof that stops short of it), and nothing more.
func TestProofLengths(t *testing.T) {
	key := func(b byte) []byte { return []byte{b, b, b} }
	row := func(seq int32, kind string, pub []byte, signer []byte) db.UserDeviceKey {
		env := policy.Envelope{Payload: "e30", Signatures: []policy.Signature{}}
		if signer != nil {
			env.Signatures = []policy.Signature{{Type: "ed25519", KeyID: policy.KeyIDFor(signer), Signature: "AA"}}
		}
		raw, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return db.UserDeviceKey{ChainSeq: seq, Kind: kind, PublicKey: pub, LinkEnvelope: raw}
	}
	p, a, b := key(1), key(2), key(3)
	rows := []db.UserDeviceKey{
		row(0, "PASSKEY", p, nil),     // implicit passkey root
		row(1, "CLI", a, p),           // A, linked by the passkey
		row(2, "MACHINE", key(10), a), // a machine A enrolled
		row(3, "CLI", b, a),           // B, linked by A
		row(4, "MACHINE", key(11), b), // machines B enrolled
		row(5, "MACHINE", key(12), b),
		row(6, "MACHINE", key(13), p), // and one the passkey enrolled
		row(7, "MACHINE", key(14), b),
	}

	lengths, err := ProofLengths(rows)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{1, 2, 3, 4}; !slices.Equal(lengths[:4], want) {
		t.Fatalf("no revocation: lengths %v, want %v", lengths[:4], want)
	}
	if n, _ := SignerProofLength(rows); n != 4 {
		t.Fatalf("signer proof %d, want 4: the machines after the last signing key are not needed", n)
	}

	// A is revoked at chain length 6. A signed links 2 and 3, so every proof that holds them must reach position 6.
	rows[1].RevokedAt = pgtype.Timestamptz{Valid: true}
	rows[1].RevokedAtChainSeq = pgtype.Int4{Int32: 6, Valid: true}
	lengths, err = ProofLengths(rows)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{1, 2, 6, 6, 6, 6, 7}; !slices.Equal(lengths[:7], want) {
		t.Fatalf("A revoked at 6: lengths %v, want %v", lengths[:7], want)
	}
	if n, _ := SignerProofLength(rows); n != 6 {
		t.Fatalf("signer proof %d, want 6 (B's proof reaches A's revocation position)", n)
	}
}

// TestHeadAtMachineEntry: the head after a MACHINE entry is the hash of its embedded MACHINE link, as the verifier's
// replay computes it, so a revocation recorded while a MACHINE entry is the head names a head a proof can reach.
func TestHeadAtMachineEntry(t *testing.T) {
	link := policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: "u", ChainSeq: 1, Kind: policy.KindMachine, Label: "m"}
	payload, err := policy.NewApprovalPayload(policy.MachinePolicy{Type: policy.TypeMachinePolicy, Version: 1, IssuedAt: policy.NewTimestamp(time.Now())}, link)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.NewEnvelope(payload).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	head, err := HeadAtChainSeq([]db.UserDeviceKey{{ChainSeq: 0}, {ChainSeq: 1, LinkEnvelope: raw}}, 2)
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.ChainEntryHash(payload)
	if err != nil {
		t.Fatal(err)
	}
	if head != want || head == policy.HashBase64URL(payload) {
		t.Fatalf("head %s, want the MACHINE link's hash %s", head, want)
	}
}
