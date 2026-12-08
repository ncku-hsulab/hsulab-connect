package api

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestIsSignerMatchesPinnedUsers checks the signer test behind the login account list: only users the signed
// policy pins as signers count, not whoever merely holds a grant.
func TestIsSignerMatchesPinnedUsers(t *testing.T) {
	doc := policy.MachinePolicy{Signers: []policy.SignerChain{{UserID: "user-a"}, {UserID: "user-b"}}}
	if !isSigner(doc, "user-a") || !isSigner(doc, "user-b") {
		t.Fatal("pinned signers must match")
	}
	if isSigner(doc, "user-c") || isSigner(doc, "") {
		t.Fatal("unpinned users must not match")
	}
	if isSigner(policy.MachinePolicy{}, "user-a") {
		t.Fatal("an empty policy has no signers")
	}
}
