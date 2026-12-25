package relay

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// nextPolicy returns the version of the next Policy frame.
func nextPolicy(t *testing.T, in *inbox) uint64 {
	t.Helper()
	env := in.wait(5*time.Second, func(e *controlv1.Envelope) bool { return e.GetPolicy() != nil })
	if env == nil {
		t.Fatal("no Policy frame")
	}
	decoded, err := policy.DecodeEnvelope(env.GetPolicy().GetEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(decoded.Payload)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.MachinePolicyOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	return doc.Version
}

// TestOfflineMachineGetsEveryPolicyVersion: a machine accepts only the version after its own, so one that was offline
// while several were signed gets each of them in order, and then the live ones.
func TestOfflineMachineGetsEveryPolicyVersion(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(52)
	id := newClientIdentity(t, 0x52, r.pki.roots)
	r.feed.machineKeyItem(mid, id.key.Public().(ed25519.PublicKey), ownerA)
	for v := uint64(1); v <= 4; v++ {
		r.feed.policyItem(mid, v, forwardService("ssh", 22))
	}
	waitFor(t, 5*time.Second, "policies applied", func() bool { p, _ := r.dir.currentPolicy(mid); return p.version == 4 })

	hello := daemonHello(mid, []byte("path-offline-0001"), false)
	hello.PolicyVersion = 1
	in, _ := openControl(t, id.dial(t, r, transport.KindQUIC), hello)
	for want := uint64(2); want <= 4; want++ {
		if got := nextPolicy(t, in); got != want {
			t.Fatalf("got version %d, want %d: hsulabd refuses a gap (policy_version_gap)", got, want)
		}
	}
	r.feed.policyItem(mid, 5, forwardService("ssh", 22))
	if got := nextPolicy(t, in); got != 5 {
		t.Fatalf("live version %d, want 5", got)
	}
}

// TestOnlineMachineCatchesUp: a machine whose catch-up failed when it connected gets the missed versions as soon as the
// feed brings a new one.
func TestOnlineMachineCatchesUp(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(53)
	id := newClientIdentity(t, 0x53, r.pki.roots)
	r.feed.machineKeyItem(mid, id.key.Public().(ed25519.PublicKey), ownerA)
	for v := uint64(1); v <= 3; v++ {
		r.feed.policyItem(mid, v, forwardService("ssh", 22))
	}
	waitFor(t, 5*time.Second, "policies applied", func() bool { p, _ := r.dir.currentPolicy(mid); return p.version == 3 })

	r.feed.failPolicyVersions.Store(true)
	hello := daemonHello(mid, []byte("path-behind-00001"), false)
	hello.PolicyVersion = 1
	in, _ := openControl(t, id.dial(t, r, transport.KindQUIC), hello)
	waitFor(t, 5*time.Second, "the first catch-up failed", func() bool { return !r.feed.failPolicyVersions.Load() })
	r.feed.policyItem(mid, 4, forwardService("ssh", 22))
	for want := uint64(2); want <= 4; want++ {
		if got := nextPolicy(t, in); got != want {
			t.Fatalf("got version %d, want %d", got, want)
		}
	}
}
