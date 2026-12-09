package relay

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestReplayCompleteEndsCatchUp (PROTOCOL.md 12.25): after Welcome the relay replays the machine's state and then
// sends ReplayComplete. Every replayed frame comes before it, and its feed_seq covers the replayed feed items.
func TestReplayCompleteEndsCatchUp(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(48)
	id := newClientIdentity(t, 0x48, r.pki.roots)
	r.feed.machineKeyItem(mid, id.key.Public().(ed25519.PublicKey), ownerA)
	redSeq := r.feed.addChange(mid, map[string]any{"changeKind": "disable_ssh"})
	waitFor(t, 5*time.Second, "reduction applied", func() bool { return len(r.dir.reductionsFor(mid)) == 1 })

	for _, path := range []string{"path-replay-0001", "path-replay-0002"} { // a fresh session and a replacement
		sess := id.dial(t, r, transport.KindQUIC)
		in, _ := openControl(t, sess, daemonHello(mid, []byte(path), false))
		var seen []string
		done := in.wait(5*time.Second, func(e *controlv1.Envelope) bool {
			switch {
			case e.GetWelcome() != nil:
				seen = append(seen, "welcome")
			case e.GetReduction() != nil:
				seen = append(seen, "reduction")
			case e.GetMachineSettings() != nil:
				seen = append(seen, "settings")
			}
			return e.GetReplayComplete() != nil
		})
		if done == nil {
			t.Fatalf("%s: no ReplayComplete", path)
		}
		if len(seen) != 3 || seen[0] != "welcome" || seen[1] != "reduction" || seen[2] != "settings" {
			t.Fatalf("%s: frames before ReplayComplete %v, want welcome, reduction, settings", path, seen)
		}
		if got := done.GetReplayComplete().GetFeedSeq(); got < redSeq {
			t.Fatalf("%s: feed_seq %d does not cover the reduction at %d", path, got, redSeq)
		}
		_ = sess.Close()
	}
}
