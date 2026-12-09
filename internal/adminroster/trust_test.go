package adminroster

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestRootMatchedPinsH7: a pin is trusted only when its root is the root the verified roster names for that user. An
// older root of an administrator (a reset), a root the roster does not name, and a user the roster does not name are
// all dropped.
func TestRootMatchedPinsH7(t *testing.T) {
	doc := policy.AdminRoster{Admins: []policy.SignerChain{
		{UserID: "alice", RootKeyID: "alice-current"},
		{UserID: "bob", RootKeyID: "bob-root"},
	}}
	pins := []policy.SignerChain{
		{UserID: "alice", RootKeyID: "alice-current"},
		{UserID: "alice", RootKeyID: "alice-before-reset"},
		{UserID: "bob", RootKeyID: "bob-root"},
		{UserID: "carol", RootKeyID: "carol-root"},
	}
	got := rootMatchedPins(pins, doc)
	want := []policy.SignerChain{
		{UserID: "alice", RootKeyID: "alice-current"},
		{UserID: "bob", RootKeyID: "bob-root"},
	}
	if len(got) != len(want) {
		t.Fatalf("pins = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pin %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if none := rootMatchedPins(pins, policy.AdminRoster{}); len(none) != 0 {
		t.Fatalf("an empty roster trusts %+v, want nothing", none)
	}
}
