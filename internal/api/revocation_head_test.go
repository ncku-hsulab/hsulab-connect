package api

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestRevokedKeysCarryCanonicalHead: the revocation position of a device key is its chain length and the head hash
// of the stored link at that length. A fork of the chain can never produce that head (PROTOCOL.md 12.1a).
func TestRevokedKeysCarryCanonicalHead(t *testing.T) {
	user := uuid.New()
	links := make([]policy.Envelope, 3)
	for i := range links {
		links[i] = policy.Envelope{Payload: policy.EncodeBase64URL([]byte(`{"chain":` + string(rune('0'+i)) + `}`)), Signatures: []policy.Signature{}}
	}
	var rows []db.UserDeviceKey
	for i, l := range links {
		raw, err := l.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, db.UserDeviceKey{
			UserID: user, PublicKey: []byte{byte(i + 1)}, ChainSeq: int32(i), LinkEnvelope: raw,
		})
	}
	// The key at position 1 was revoked when the chain had 2 links (its revokedAtChainSeq is 2).
	rows[1].RevokedAt = pgtype.Timestamptz{Valid: true}
	rows[1].RevokedAtChainSeq = pgtype.Int4{Int32: 2, Valid: true}

	got, err := revokedKeysOf(rows)
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.LinkHeadHash(links[1])
	if err != nil {
		t.Fatal(err)
	}
	key := policy.KeyIDFor(rows[1].PublicKey)
	rk, ok := got[key]
	if !ok {
		t.Fatalf("revoked key missing from %v", got)
	}
	if rk.ChainSeq != 2 || rk.HeadHash != want {
		t.Fatalf("revocation position = %+v, want chainSeq 2 head %s", rk, want)
	}
}
