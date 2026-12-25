package relay

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
)

// revokeKey feeds the revocation of a key in one member's chain and waits until the relay applied it.
func revokeKey(t *testing.T, r *testRelay, userID, keyID string) {
	t.Helper()
	seq := r.feed.addChange("", map[string]any{"changeKind": accesschange.KindDeviceKey, "userId": userID, "keyId": keyID})
	waitFor(t, 5*time.Second, "revocation applied", func() bool { return r.dir.lastFeedSeq() >= seq })
}

// admission is what a new session with the key gets: the member it acts for, or the reason it is refused.
func admission(t *testing.T, r *testRelay, id testClientIdentity, hello *controlv1.Hello) string {
	t.Helper()
	in, _ := openControl(t, id.dial(t, r, transport.KindQUIC), hello)
	env := in.wait(5*time.Second, func(e *controlv1.Envelope) bool { return isWelcome(e) || e.GetGoodbye() != nil })
	if env == nil {
		t.Fatal("no answer to Hello")
	}
	if reason, ok := goodbyeReason(env); ok {
		return reason
	}
	return "welcome"
}

// TestRevocationCountsForItsMemberOnly (PROTOCOL.md 12.35, rule 5): a member who lists another member's computer and
// machine keys and revokes them ends nothing of that member. The owner's own revocations end both.
func TestRevocationCountsForItsMemberOnly(t *testing.T) {
	r := startRelay(t, nil)
	mach, cli := newClientIdentity(t, 0x91, r.pki.roots), newClientIdentity(t, 0x92, r.pki.roots)
	mid := uuidOf(91)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-member-00000"), forwardService("svc", 8888))
	acceptTargetStreams(t, dm.sess, echo)
	cliSess, cin := setupCLI(t, r, cli, ownerA)
	s := openForward(t, cliSess, mid, "svc", "", 8888)
	ping := func() {
		t.Helper()
		if _, err := s.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if got := readFull(t, s, 4, 5*time.Second); string(got) != "ping" {
			t.Fatalf("echo = %q", got)
		}
	}
	ping()

	for _, key := range []ed25519.PublicKey{cli.key.Public().(ed25519.PublicKey), mach.key.Public().(ed25519.PublicKey)} {
		r.feed.deviceItem(ownerB, key)
		revokeKey(t, r, ownerB, transport.KeyID(key))
	}
	ping()
	if cin.closed(200*time.Millisecond) || dm.in.closed(200*time.Millisecond) {
		t.Fatal("another member's revocation ended a session")
	}
	if got := admission(t, r, cli, cliHello()); got != "welcome" {
		t.Fatalf("the owner's computer: %s", got)
	}
	if got := admission(t, r, mach, daemonHello(mid, []byte("path-member-00001"), false)); got != "welcome" {
		t.Fatalf("the owner's machine: %s", got)
	}

	revokeKey(t, r, ownerA, cli.keyID)
	if reason, ok := gotGoodbye(cin, 5*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("the owner's own revocation: goodbye=%q ok=%v", reason, ok)
	}
	if got := admission(t, r, cli, cliHello()); got != goodbyeRevoked {
		t.Fatalf("a computer its owner revoked: %s", got)
	}
	revokeKey(t, r, ownerA, mach.keyID)
	if got := admission(t, r, mach, daemonHello(mid, []byte("path-member-00002"), false)); got != goodbyeRevoked {
		t.Fatalf("a machine its owner revoked: %s", got)
	}
}

// TestOneComputerInTwoAccounts: the relay admits a key for the first account that may use it. Revoking it in one account
// ends the sessions of that account, and the computer goes on with the other.
func TestOneComputerInTwoAccounts(t *testing.T) {
	r := startRelay(t, nil)
	mach, cli := newClientIdentity(t, 0x93, r.pki.roots), newClientIdentity(t, 0x94, r.pki.roots)
	mid := uuidOf(93)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-shared-00000"), forwardService("svc", 8888))
	headers := make(chan *controlv1.StreamHeader, 1)
	acceptTargetStreams(t, dm.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		headers <- h
		echo(h, s)
	})
	actsFor := func(sess transport.Session) string {
		t.Helper()
		openForward(t, sess, mid, "svc", grantOne, 8888)
		select {
		case h := <-headers:
			return h.GetRequester().GetUserId()
		case <-time.After(5 * time.Second):
			t.Fatal("the stream did not reach the machine")
			return ""
		}
	}
	first, in := setupCLI(t, r, cli, ownerA)
	r.feed.deviceItem(ownerB, cli.key.Public().(ed25519.PublicKey))
	if got := actsFor(first); got != ownerA {
		t.Fatalf("the first session acts for %s", got)
	}
	revokeKey(t, r, ownerA, cli.keyID)
	if reason, ok := gotGoodbye(in, 5*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("goodbye=%q ok=%v", reason, ok)
	}
	second, in := setupCLI(t, r, cli, ownerB)
	if got := actsFor(second); got != ownerB {
		t.Fatalf("the second session acts for %s", got)
	}
	revokeKey(t, r, ownerB, cli.keyID)
	if reason, ok := gotGoodbye(in, 5*time.Second); !ok || reason != goodbyeRevoked {
		t.Fatalf("goodbye=%q ok=%v", reason, ok)
	}
	if got := admission(t, r, cli, cliHello()); got != goodbyeRevoked {
		t.Fatalf("a computer revoked in both accounts: %s", got)
	}
}

// TestKeyChangeNeedsItsMember: a key change that names no member says nothing the relay can apply.
func TestKeyChangeNeedsItsMember(t *testing.T) {
	r := startRelay(t, nil)
	for _, kind := range []string{accesschange.KindDeviceKey, accesschange.KindSessionKey} {
		raw, id := changeLine(t, 9100, kind, "", map[string]any{"keyId": "sha256:k"})
		r.applyFeedItem(raw)
		if _, ok := storedChange(r, id); ok {
			t.Fatalf("%s without a member was stored", kind)
		}
	}
}
