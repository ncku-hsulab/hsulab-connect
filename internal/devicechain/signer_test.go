package devicechain

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// A verifier reads at most MaxChainLinks links, so a signer whose proof needs more is refused here and not cut short.
func TestSignerLinksLimit(t *testing.T) {
	raw, err := policy.NewEnvelope([]byte("{}")).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]db.UserDeviceKey, policy.MaxChainLinks+1)
	for i := range rows {
		rows[i] = db.UserDeviceKey{ChainSeq: int32(i), Kind: "CLI", PublicKey: binary.BigEndian.AppendUint32(nil, uint32(i)), LinkEnvelope: raw}
	}
	last := len(rows) - 1
	if links, err := SignerLinks(rows, rows[last-1]); err != nil || len(links) != policy.MaxChainLinks {
		t.Fatalf("%d links, %v, want exactly the limit", len(links), err)
	}
	if _, err := SignerLinks(rows, rows[last]); !errors.Is(err, errProofTooLong) {
		t.Fatalf("one link over the limit: %v", err)
	}
	// Rows that are not one whole chain prove nothing.
	if _, err := SignerLinks(rows[:last], rows[last]); err == nil {
		t.Fatal("the signer is not in the chain")
	}
}
