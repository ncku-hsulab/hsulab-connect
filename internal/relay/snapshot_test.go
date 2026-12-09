package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// isAccessView matches an AccessView message with at least the given version.
func isAccessView(version uint64) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		return e.GetAccessView() != nil && e.GetAccessView().GetVersion() >= version
	}
}

// isRevocationOf matches a Revocations message that carries an item for subject.
func isRevocationOf(subject string) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		if e.GetRevocations() == nil {
			return false
		}
		for _, it := range e.GetRevocations().GetItems() {
			if it.GetSubjectId() == subject {
				return true
			}
		}
		return false
	}
}

// accessViewItemFor builds a feed item for one owner with one machine entry.
func accessViewItemFor(owner string, version uint64, machineName string) map[string]any {
	noise := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return map[string]any{
		"ownerUserId": owner,
		"version":     version,
		"entries": []any{map[string]any{
			"machineId":   uuidOf(30),
			"machineName": machineName,
			"noiseKey":    noise,
			"grantId":     "owner",
			"services":    []any{map[string]any{"name": "ssh", "protocol": "TCP", "port": 22}},
			"anyPort":     true,
			"sshAccounts": []any{"alice"},
			"ssh":         true,
		}},
	}
}

// TestSnapshotBootAppliesStateAndResumesFeed fills the feed before the relay starts. The relay must
// load the snapshot (keys, policy, a device revocation with its chain position), set its feed cursor
// to the snapshot sequence, and only then follow the feed from that sequence.
func TestSnapshotBootAppliesStateAndResumesFeed(t *testing.T) {
	feed := newFakeFeed(t)
	key := testKey(0x61)
	pub := key.Public().(ed25519.PublicKey)
	mid := uuidOf(20)
	feed.machineKeyItem(mid, pub, ownerA)              // seq 1
	feed.policyItem(mid, 1, forwardService("ssh", 22)) // seq 2
	feed.add("revocation", "", map[string]any{         // seq 3
		"revocationKind": "device_key", "keyId": "sha256:snapshot-device", "revokedAtChainSeq": 4,
	})
	feed.snapshotUpTo = 3

	r := startRelayOn(t, feed, nil)
	waitMachineKnown(t, r, mid, transport.KeyID(pub))
	waitFor(t, 5*time.Second, "snapshot cursor", func() bool { return r.dir.lastFeedSeq() == 3 })
	if pol, ok := r.dir.currentPolicy(mid); !ok || pol.version != 1 {
		t.Fatalf("policy after snapshot: ok=%v version=%d", ok, pol.version)
	}
	revs := r.dir.revocationsFor(mid)
	if len(revs) != 1 || revs[0].subjectID != "sha256:snapshot-device" || revs[0].revokedAtChainSeq != 4 {
		t.Fatalf("revocations after snapshot = %+v", revs)
	}

	// New feed items resume after the snapshot sequence, not from zero.
	feed.policyItem(mid, 2, forwardService("ssh", 22)) // seq 4
	waitFor(t, 5*time.Second, "feed item after snapshot", func() bool { return r.dir.lastFeedSeq() == 4 })
	if pol, _ := r.dir.currentPolicy(mid); pol.version != 2 {
		t.Fatalf("policy after feed resume = %d, want 2", pol.version)
	}
	reqs := feed.feedRequests()
	if len(reqs) == 0 || reqs[0] != 3 {
		t.Fatalf("first feed request after = %v, want 3", reqs)
	}
}

// TestAccessViewPushedToOnlineOwnedMachineAndSentOnConnect checks the owner scope of an access view,
// the version rule, and the replay after a new control stream.
func TestAccessViewPushedToOnlineOwnedMachineAndSentOnConnect(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x62, r.pki.roots)
	mid := uuidOf(21)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-view-000000"))
	other := newClientIdentity(t, 0x68, r.pki.roots)
	om := setupMachine(t, r, other, uuidOf(22), ownerB, []byte("path-view-other0"))

	r.feed.add("access_view", "", accessViewItemFor(ownerA, 1, "lab-a"))
	env := dm.in.wait(3*time.Second, isAccessView(1))
	if env == nil {
		t.Fatal("online owned machine got no access view")
	}
	view := env.GetAccessView()
	if len(view.GetEntries()) != 1 || view.GetEntries()[0].GetMachineName() != "lab-a" {
		t.Fatalf("view entries = %v", view.GetEntries())
	}
	entry := view.GetEntries()[0]
	if len(entry.GetNoiseKey()) != 32 || entry.GetServices()[0].GetPort() != 22 || !entry.GetAnyPort() || !entry.GetSsh() ||
		len(entry.GetSshAccounts()) != 1 || entry.GetSshAccounts()[0] != "alice" {
		t.Fatalf("entry mapped wrongly: %v", entry)
	}

	// The same version again is not pushed.
	seq := r.feed.add("access_view", "", accessViewItemFor(ownerA, 1, "lab-a-again"))
	waitFor(t, 3*time.Second, "duplicate view applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	if dm.in.wait(300*time.Millisecond, isAccessView(1)) != nil {
		t.Fatal("unchanged version was pushed again")
	}

	// A newer version is pushed, and not to the other owner's machine.
	r.feed.add("access_view", "", accessViewItemFor(ownerA, 2, "lab-a-renamed"))
	if dm.in.wait(3*time.Second, isAccessView(2)) == nil {
		t.Fatal("newer version was not pushed")
	}
	if om.in.wait(300*time.Millisecond, isAccessView(1)) != nil {
		t.Fatal("another owner's machine received this view")
	}

	// A new control stream gets the current view after Welcome.
	sess := mach.dial(t, r, transport.KindQUIC)
	in2, _ := openControl(t, sess, daemonHello(mid, []byte("path-view-second0"), false))
	if in2.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("reconnect got no Welcome")
	}
	if in2.wait(5*time.Second, isAccessView(2)) == nil {
		t.Fatal("reconnect did not receive the current access view")
	}
}

// TestPendingCommandSurvivesReconnectUntilResult checks that a command written while the machine is
// offline is delivered on each control connect until a CommandResult clears it.
func TestPendingCommandSurvivesReconnectUntilResult(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x63, r.pki.roots)
	mid := uuidOf(23)
	r.feed.machineKeyItem(mid, mach.key.Public().(ed25519.PublicKey), ownerA)
	r.feed.add("command", mid, map[string]any{"commandId": "cmd-offline", "commandKind": "RESTART"})
	waitMachineKnown(t, r, mid, mach.keyID)
	waitFor(t, 3*time.Second, "command pending", func() bool { return len(r.hub.pendingCommands(mid)) == 1 })

	isCmd := func(e *controlv1.Envelope) bool {
		return e.GetCommand() != nil && e.GetCommand().GetId() == "cmd-offline"
	}
	connect := func(path string) *daemon {
		sess := mach.dial(t, r, transport.KindQUIC)
		in, ctrl := openControl(t, sess, daemonHello(mid, []byte(path), false))
		if in.wait(5*time.Second, isWelcome) == nil {
			t.Fatal("no Welcome")
		}
		return &daemon{sess: sess, ctrl: ctrl, in: in, machineID: mid}
	}

	first := connect("path-cmd-first-00")
	if first.in.wait(3*time.Second, isCmd) == nil {
		t.Fatal("first connect did not get the pending command")
	}
	// Close without answering: the command must come back on the next connect.
	_ = first.sess.Close()
	waitFor(t, 3*time.Second, "machine offline", func() bool { return !r.hub.isOnline(mid) })

	second := connect("path-cmd-second0")
	if second.in.wait(3*time.Second, isCmd) == nil {
		t.Fatal("pending command not redelivered after reconnect")
	}
	second.send(t, &controlv1.Envelope{Body: &controlv1.Envelope_CommandResult{
		CommandResult: &controlv1.CommandResult{Id: "cmd-offline", Ok: true},
	}})
	waitFor(t, 3*time.Second, "command cleared", func() bool { return len(r.hub.pendingCommands(mid)) == 0 })

	third := connect("path-cmd-third000")
	if third.in.wait(1*time.Second, isCmd) != nil {
		t.Fatal("command delivered again after its result")
	}
}

// TestDeviceRevocationCarriesChainPosition checks that revokedAtChainSeq reaches the daemon live and
// again on the Welcome replay of a new control stream.
func TestDeviceRevocationCarriesChainPosition(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x64, r.pki.roots)
	mid := uuidOf(24)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-rev-000000000"))

	devKey := transport.KeyID(testKey(0x65).Public().(ed25519.PublicKey))
	seq := r.feed.add("revocation", "", map[string]any{"revocationKind": "device_key", "keyId": devKey, "revokedAtChainSeq": 9})
	waitFor(t, 3*time.Second, "revocation applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	live := dm.in.wait(3*time.Second, isRevocationOf(devKey))
	if live == nil {
		t.Fatal("live revocation not sent to the online machine")
	}
	if got := live.GetRevocations().GetItems()[0].GetRevokedAtChainSeq(); got != 9 {
		t.Fatalf("live revokedAtChainSeq = %d, want 9", got)
	}

	sess := mach.dial(t, r, transport.KindQUIC)
	in2, _ := openControl(t, sess, daemonHello(mid, []byte("path-rev-second0000"), false))
	if in2.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("reconnect got no Welcome")
	}
	replay := in2.wait(5*time.Second, isRevocationOf(devKey))
	if replay == nil {
		t.Fatal("welcome did not replay the device revocation")
	}
	if got := replay.GetRevocations().GetItems()[0].GetRevokedAtChainSeq(); got != 9 {
		t.Fatalf("replayed revokedAtChainSeq = %d, want 9", got)
	}
}

// TestRevokedUnseenDeviceGetsRevokedNotUnknown checks that a key revoked before the relay ever saw
// it in a chain is reported as revoked, which is the reason that carries no penalty.
func TestRevokedUnseenDeviceGetsRevokedNotUnknown(t *testing.T) {
	r := startRelay(t, nil)
	gone := newClientIdentity(t, 0x66, r.pki.roots)
	seq := r.feed.add("user_chain", "", map[string]any{"userId": ownerA, "keyId": gone.keyID, "revoked": true})
	waitFor(t, 3*time.Second, "revoked key applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	sess := gone.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, sess, cliHello())
	if reason, ok := gotGoodbye(in, 5*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("revoked unseen device: goodbye=%q ok=%v, want %q", reason, ok, goodbyeRevoked)
	}
}

// TestSnapshotRevocationReachesDaemonOnWelcome: a relay that boots from a snapshot holding a device-key revocation (the
// feed no longer has the item) replays it to a fresh daemon on Welcome, with its roster version.
func TestSnapshotRevocationReachesDaemonOnWelcome(t *testing.T) {
	feed := newFakeFeed(t)
	pub := testKey(0x73).Public().(ed25519.PublicKey)
	mid := uuidOf(21)
	devKey := transport.KeyID(testKey(0x74).Public().(ed25519.PublicKey))
	feed.machineKeyItem(mid, pub, ownerA)              // seq 1
	feed.policyItem(mid, 1, forwardService("ssh", 22)) // seq 2
	feed.add("revocation", "", map[string]any{         // seq 3
		"revocationKind": "device_key", "keyId": devKey, "revokedAtChainSeq": 4,
		"revokedAtHeadHash": "sha256:snapshot-head", "keyRevocation": map[string]any{"payload": "e30", "signatures": []any{}},
	})
	feed.snapshotUpTo = 3

	r := startRelayOn(t, feed, nil)
	waitMachineKnown(t, r, mid, transport.KeyID(pub))
	waitFor(t, 5*time.Second, "snapshot cursor", func() bool { return r.dir.lastFeedSeq() == 3 })

	mach := newClientIdentity(t, 0x73, r.pki.roots)
	sess := mach.dial(t, r, transport.KindQUIC)
	in, _ := openControl(t, sess, daemonHello(mid, []byte("path-snaprev-0000"), false))
	if in.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("fresh daemon got no Welcome")
	}
	replay := in.wait(5*time.Second, isRevocationOf(devKey))
	if replay == nil {
		t.Fatal("welcome did not replay the snapshot revocation")
	}
	if got := replay.GetRevocations().GetItems()[0].GetKeyRevocation(); string(got) != `{"payload":"e30","signatures":[]}` {
		t.Fatalf("replayed key_revocation = %s", got)
	}
}
