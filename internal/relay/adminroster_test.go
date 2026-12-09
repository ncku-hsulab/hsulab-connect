package relay

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// isAdminRoster matches the roster message with at least n versions.
func isAdminRoster(n int) func(*controlv1.Envelope) bool {
	return func(e *controlv1.Envelope) bool {
		return e.GetAdminRoster() != nil && len(e.GetAdminRoster().GetVersions()) >= n
	}
}

// rosterItem is an admin_roster feed payload with the given versions (each a canonical envelope JSON object).
func rosterItem(version uint64, envelopes ...string) map[string]any {
	raws := make([]json.RawMessage, 0, len(envelopes))
	for _, e := range envelopes {
		raws = append(raws, json.RawMessage(e))
	}
	return map[string]any{"version": version, "envelopes": raws}
}

// TestAdminRosterPushedAndSentOnConnect: an admin_roster feed item reaches an online daemon at once, and a daemon that
// connects later gets the chain on its Welcome. An older chain does not replace a newer one.
func TestAdminRosterPushedAndSentOnConnect(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x70, r.pki.roots)
	mid := uuidOf(30)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-roster-000000"))

	seq := r.feed.add(kindAdminRoster, "", rosterItem(2, `{"payload":"e30","signatures":[]}`, `{"payload":"e31","signatures":[]}`))
	waitFor(t, 3*time.Second, "roster applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	live := dm.in.wait(3*time.Second, isAdminRoster(2))
	if live == nil {
		t.Fatal("online daemon was not sent the roster")
	}
	if got := string(live.GetAdminRoster().GetVersions()[1]); got != `{"payload":"e31","signatures":[]}` {
		t.Fatalf("second version bytes %q", got)
	}

	// An older chain arriving later is ignored.
	seq = r.feed.add(kindAdminRoster, "", rosterItem(1, `{"payload":"e30","signatures":[]}`))
	waitFor(t, 3*time.Second, "older roster applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	if chain, ok := r.dir.rosterChain(); !ok || len(chain) != 2 {
		t.Fatalf("held roster after an older item: %d versions", len(chain))
	}

	sess := mach.dial(t, r, transport.KindQUIC)
	in2, _ := openControl(t, sess, daemonHello(mid, []byte("path-roster-second0"), false))
	if in2.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("reconnect got no Welcome")
	}
	if in2.wait(5*time.Second, isAdminRoster(2)) == nil {
		t.Fatal("reconnect did not receive the roster chain")
	}
}

// TestDeviceRevocationCarriesRosterVersion: a device_key revocation feed item with rosterVersion yields a Revocation with
// that roster_version, both live and on the Welcome replay.
func TestDeviceRevocationCarriesKeyRevocation(t *testing.T) {
	r := startRelay(t, nil)
	mach := newClientIdentity(t, 0x71, r.pki.roots)
	mid := uuidOf(31)
	dm := setupMachine(t, r, mach, mid, ownerA, []byte("path-rosrev-00000"))

	devKey := transport.KeyID(testKey(0x72).Public().(ed25519.PublicKey))
	keyRev := map[string]any{"payload": "e30", "signatures": []any{}}
	keyRevBytes, err := json.Marshal(keyRev)
	if err != nil {
		t.Fatal(err)
	}
	seq := r.feed.add("revocation", "", map[string]any{"revocationKind": "device_key", "keyId": devKey, "revokedAtChainSeq": 4, "keyRevocation": keyRev})
	waitFor(t, 3*time.Second, "revocation applied", func() bool { return r.dir.lastFeedSeq() >= seq })
	live := dm.in.wait(3*time.Second, isRevocationOf(devKey))
	if live == nil {
		t.Fatal("live revocation not sent")
	}
	if got := live.GetRevocations().GetItems()[0].GetKeyRevocation(); string(got) != string(keyRevBytes) {
		t.Fatalf("live key_revocation = %s, want %s", got, keyRevBytes)
	}

	sess := mach.dial(t, r, transport.KindQUIC)
	in2, _ := openControl(t, sess, daemonHello(mid, []byte("path-rosrev-second"), false))
	if in2.wait(5*time.Second, isWelcome) == nil {
		t.Fatal("reconnect got no Welcome")
	}
	replay := in2.wait(5*time.Second, isRevocationOf(devKey))
	if replay == nil {
		t.Fatal("welcome did not replay the device revocation")
	}
	if got := replay.GetRevocations().GetItems()[0].GetKeyRevocation(); string(got) != string(keyRevBytes) {
		t.Fatalf("replayed key_revocation = %s, want %s", got, keyRevBytes)
	}
}
