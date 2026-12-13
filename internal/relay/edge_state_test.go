package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestEdgeStateTerminalReplacement(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	r, key, want := testTerminalEdge(t, func(context.Context, TerminalEdgeRequest) (net.Conn, error) {
		return edgePipe{a, "10.77.1.10:22"}, nil
	})
	pub, owner, ok := r.dir.machineKey(want.MachineID)
	if !ok {
		t.Fatal("fixture machine missing")
	}
	k, ok := r.dir.terminalKey(key.keyID, time.Now())
	if !ok {
		t.Fatal("fixture key missing")
	}
	item := internalfeed.TerminalKeyItem(db.TerminalKey{
		UserID: uuid.MustParse(k.userID), MachineID: uuid.MustParse(k.machineID),
		KeyID: k.keyID, PublicKey: k.pub, NoiseKey: make([]byte, 32),
		OpenUntil: pgtype.Timestamptz{Time: k.openUntil, Valid: true},
		ExpiresAt: pgtype.Timestamptz{Time: k.expiresAt, Valid: true},
	})
	item["kind"] = kindTerminalKey
	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	state := internalfeed.EdgeState{
		Machines:     []internalfeed.EdgeMachine{{ID: want.MachineID, KeyID: want.MachineKeyID, PublicKey: policy.EncodeBase64URL(pub), Owner: owner}},
		TerminalKeys: []json.RawMessage{raw},
	}
	replace := func() {
		t.Helper()
		if err := r.replaceTerminal(state); err != nil {
			t.Fatal(err)
		}
	}
	replace()
	c := dialBrowser(t, r, testPortalOrigin)
	deadline := time.Now().Add(3 * time.Second)
	_ = b.SetDeadline(deadline)
	_ = c.SetDeadline(deadline)
	sendHello(t, c, key.keyID, key.priv, clientstream.NewSSHHeader("", "", want.MachineID, want.GrantID, want.Account))
	if _, err := clientstream.ReadHeader(b); err != nil {
		t.Fatal(err)
	}

	// A new snapshot of the same key must leave the existing splice intact.
	replace()
	if _, err := io.WriteString(c, "ok"); err != nil {
		t.Fatal(err)
	}
	var buf [2]byte
	if _, err := io.ReadFull(b, buf[:]); err != nil || string(buf[:]) != "ok" {
		t.Fatalf("refresh interrupted a live terminal: %v", err)
	}

	// A demotion can retire a terminal key and clear its event in one
	// transaction. The next snapshot has no change event to replay.
	state.TerminalKeys = nil
	replace()
	wantRefusal(t, c, goodbyeRevoked)
	if _, err := b.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("target left open after key withdrawal: %v", err)
	}
	waitFor(t, time.Second, "released withdrawn terminal", func() bool { _, n := r.hub.streamCounts(); return n == 0 })
}

func TestEdgeStateRouteReplacement(t *testing.T) {
	var routes edgeRoutes
	app := internalfeed.EdgeRoute{ID: uuidOf(1), MachineID: uuidOf(2), Service: "app", Port: 8080}
	alias := app
	alias.ID, alias.Service = uuidOf(3), "alias"
	replace := func(next ...internalfeed.EdgeRoute) {
		t.Helper()
		if err := routes.replace(next); err != nil {
			t.Fatal(err)
		}
	}
	active := func(want internalfeed.EdgeRoute) GatewayRoute {
		t.Helper()
		rt, ok := routes.resolve(t.Context(), want.ID)
		if !ok || rt.MachineID != want.MachineID || rt.Service.Name != want.Service || uint32(rt.approvedPort()) != want.Port {
			t.Fatal("missing active attachment")
		}
		return rt
	}
	withdrawn := func(rt GatewayRoute) {
		t.Helper()
		select {
		case <-rt.Done:
		default:
			t.Fatal("withdrawn attachment remained active")
		}
	}
	replace(app)
	first := active(app)
	replace(alias, app)
	second := active(alias)
	if active(app).Done != first.Done {
		t.Fatal("unrelated alias interrupted original route")
	}
	if err := routes.replace([]internalfeed.EdgeRoute{app, app}); !errors.Is(err, errEdgeState) || active(alias).Done != second.Done {
		t.Fatal("invalid snapshot partially applied")
	}
	app.Port++
	replace(app, alias)
	withdrawn(first)
	current := active(app)
	if active(alias).Done != second.Done {
		t.Fatal("port change interrupted another route")
	}
	replace(alias)
	withdrawn(current)
	if _, ok := routes.resolve(t.Context(), app.ID); ok {
		t.Fatal("withdrawn route resolves")
	}
	replace()
	withdrawn(second)
}

// A new key may arrive after a browser hello and an in-flight snapshot.
// No real sleeps or retries by the browser should be necessary.
func TestTerminalEdgeKeyArrival(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Relay{dir: newDirectory()}
		r.hub = newHub(r)
		empty := internalfeed.EdgeState{}
		if err := r.replaceTerminal(empty); err != nil {
			t.Fatal(err)
		}
		key := newTerminalKey(94)
		nonce := make([]byte, clientstream.BrowserNonceSize)
		h := sshHeader(uuidOf(93))
		msg, err := clientstream.BrowserAuthMessage(nonce, h)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan bool, 2)
		for _, priv := range []ed25519.PrivateKey{key.priv, testKey(98)} {
			hello := &controlv1.BrowserHello{TerminalKeyId: key.keyID, Signature: ed25519.Sign(priv, msg), Header: h}
			go func() {
				_, ok := r.dir.verifyBrowserArrival(t.Context(), hello, nonce)
				result <- ok
			}()
		}
		synctest.Wait()
		if err := r.replaceTerminal(empty); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("refused before the key arrived")
		}
		r.dir.setTerminalKey(terminalKeyRec{keyID: key.keyID, pub: key.priv.Public().(ed25519.PublicKey), expiresAt: time.Now().Add(time.Hour)}, time.Now())
		r.dir.mu.Lock()
		close(r.dir.terminalUpdated)
		r.dir.terminalUpdated = make(chan struct{})
		r.dir.mu.Unlock()
		synctest.Wait()
		if len(result) != 1 || !<-result {
			t.Fatal("expected only the valid hello to proceed")
		}
		if <-result {
			t.Fatal("bad signature accepted")
		}
	})
}
