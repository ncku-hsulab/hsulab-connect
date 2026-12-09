package api

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestChainTooLongFailsExplicitly (H-B): a pinned signer whose chain holds more links than policy.MaxChainLinks gets
// chain_too_long, not a silently missing proof. A chain at the limit is not refused for its length.
func TestChainTooLongFailsExplicitly(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	s := &Server{st: st}
	// The proof needs only each link's signatures; the links are not replayed by signerChainProof.
	fakeLink := []byte(`{"payload":"e30","signatures":[]}`)

	check := func(links int) error {
		t.Helper()
		user := uuid.New()
		root := make([]byte, 32)
		root[0] = 0xab
		if _, err := st.Pool().Exec(ctx,
			"INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, link_envelope) VALUES ($1, 'PASSKEY', $2, 'root', 0, $3)",
			user, root, fakeLink); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx, `
			INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, signed_by_id, signature, link_envelope)
			SELECT $1, 'CLI', decode(lpad(to_hex(g + 1000000), 64, '0'), 'hex'), 'link', g,
			       (SELECT id FROM user_device_keys WHERE user_id = $1 AND chain_seq = 0), '\x00'::bytea, $3
			FROM generate_series(1, $2::int) g`, user, links, fakeLink); err != nil {
			t.Fatal(err)
		}
		signers := []policy.SignerChain{{UserID: user.String(), RootKeyID: policy.KeyIDFor(root)}}
		_, _, err := s.signerChainProof(ctx, principal{UserID: user}, signers)
		return err
	}

	// Root plus MaxChainLinks-1 links: exactly at the limit, so the proof is built (the links are not replayed here).
	if err := check(policy.MaxChainLinks - 1); err != nil {
		t.Fatalf("a chain at the limit refused: %v", err)
	}

	// Root plus MaxChainLinks links: one over the limit.
	err := check(policy.MaxChainLinks)
	var pe *problemError
	if !errors.As(err, &pe) || pe.code != "chain_too_long" || pe.status != 422 {
		t.Fatalf("chain over the limit: %v, want 422 chain_too_long", err)
	}
}
