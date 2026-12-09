package relay

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestPolicyCarriesItsFeedSeq (protocol v0.19.0): a Policy frame names the feed position of the policy item that
// accepted the version, live and in the Welcome replay, so the daemon clears exactly the reductions before it.
func TestPolicyCarriesItsFeedSeq(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(49)
	id := newClientIdentity(t, 0x49, r.pki.roots)
	r.feed.machineKeyItem(mid, id.key.Public().(ed25519.PublicKey), ownerA)
	first := r.feed.policyItem(mid, 1, forwardService("ssh", 22))
	waitFor(t, 5*time.Second, "policy applied", func() bool { _, ok := r.dir.currentPolicy(mid); return ok })

	// Replay: the daemon is behind, so the relay sends the version with the seq it was accepted at.
	sess := id.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, sess, daemonHello(mid, []byte("path-feedseq-0001"), false))
	pol := in.wait(5*time.Second, func(e *controlv1.Envelope) bool { return e.GetPolicy() != nil })
	if pol == nil || pol.GetPolicy().GetFeedSeq() != first {
		t.Fatalf("replayed policy: %v, want feed_seq %d", pol, first)
	}
	// Live: a later version carries its own position.
	second := r.feed.policyItem(mid, 2, forwardService("ssh", 22))
	pol = in.wait(5*time.Second, func(e *controlv1.Envelope) bool { return e.GetPolicy() != nil })
	if pol == nil || pol.GetPolicy().GetFeedSeq() != second {
		t.Fatalf("live policy: %v, want feed_seq %d", pol, second)
	}
}

// TestSnapshotPolicyClearsNothing: a snapshot item carries the snapshot position, not the acceptance position. A
// version loaded from the snapshot is replayed with feed_seq 0, so it clears none of the reductions still in force.
func TestSnapshotPolicyClearsNothing(t *testing.T) {
	feed := newFakeFeed(t)
	key := testKey(0x62)
	pub := key.Public().(ed25519.PublicKey)
	mid := uuidOf(50)
	feed.machineKeyItem(mid, pub, ownerA)
	feed.policyItem(mid, 1, forwardService("ssh", 22))
	feed.addChange(mid, map[string]any{"changeKind": "disable_ssh"})
	feed.snapshotUpTo = 3
	r := startRelayOn(t, feed, nil)
	waitMachineKnown(t, r, mid, transport.KeyID(pub))
	// The key and the policy are applied one after the other; wait for the policy too.
	waitFor(t, 5*time.Second, "snapshot policy applied", func() bool {
		_, ok := r.dir.currentPolicy(mid)
		return ok
	})
	if pol, _ := r.dir.currentPolicy(mid); pol.feedSeq != 0 {
		t.Fatalf("snapshot policy: feedSeq=%d, want 0", pol.feedSeq)
	}
}
