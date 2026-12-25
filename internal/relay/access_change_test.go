package relay

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
)

// changeFixture is the feed shape of one change kind: whether it names a machine (the feed line's machineId) and its fields.
type changeFixture struct {
	machine bool
	fields  map[string]any
}

// changeFixtures has one item shape per change kind. The relay must accept every kind in accesschange.Kinds.
func changeFixtures(mid, grantA, grantB, user string) map[string]changeFixture {
	return map[string]changeFixture{
		accesschange.KindDeviceKey:            {false, map[string]any{"userId": user, "keyId": "sha256:rel-device", "revokedAtChainSeq": 5, "revokedAtHeadHash": "sha256:head"}},
		accesschange.KindSessionKey:           {false, map[string]any{"userId": user, "keyId": "sha256:rel-session", "revokedAtChainSeq": 6, "revokedAtHeadHash": "sha256:head"}},
		accesschange.KindGrantRevoked:         {true, map[string]any{"grantId": grantA}},
		accesschange.KindGrantExpired:         {true, map[string]any{"grantId": grantB}},
		accesschange.KindUserDisabled:         {false, map[string]any{"userId": user}},
		accesschange.KindAdminRemoved:         {false, map[string]any{"userId": user}},
		accesschange.KindMachineRemoved:       {true, nil},
		accesschange.KindDisableSSH:           {true, nil},
		accesschange.KindDisablePortalCert:    {true, nil},
		accesschange.KindRemoveService:        {true, map[string]any{"target": "jupyter"}},
		accesschange.KindUnpublishRoute:       {true, map[string]any{"target": "jupyter"}},
		accesschange.KindDisableAdmins:        {true, nil},
		accesschange.KindDisableSharedServer:  {true, nil},
		accesschange.KindRemoveGranteeAccount: {true, map[string]any{"target": user + ":alice"}},
	}
}

// changeLine builds one access_change feed line as connect-api writes it: the payload fields, then seq, kind and the
// machineId column when the change names a machine. It returns the line and the change ID.
func changeLine(t *testing.T, seq uint64, kind, machineID string, fields map[string]any) ([]byte, string) {
	t.Helper()
	id := uuid.NewString()
	line := map[string]any{
		"changeId": id, "changeKind": kind, "serverTime": time.Now().UTC().Format(time.RFC3339),
	}
	for k, v := range fields {
		line[k] = v
	}
	line["seq"] = seq
	line["kind"] = accesschange.FeedKind
	if machineID != "" {
		line["machineId"] = machineID
	}
	raw, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	return raw, id
}

// storedChange returns the change the relay holds under id.
func storedChange(r *testRelay, id string) (changeRec, bool) {
	r.dir.mu.RLock()
	defer r.dir.mu.RUnlock()
	rec, ok := r.dir.changes[id]
	return rec, ok
}

// TestEveryChangeKindIsAppliedThroughOneFunction: one feed item of every kind goes through the feed dispatcher to the one
// applier. Each is stored as one change of its kind, and the control message it sends its machine follows from its kind.
func TestEveryChangeKindIsAppliedThroughOneFunction(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(40)
	fixtures := changeFixtures(mid, uuidOf(41), uuidOf(42), uuidOf(43))
	seq := uint64(5000)
	for _, kind := range accesschange.Kinds {
		fx, ok := fixtures[kind]
		if !ok {
			t.Fatalf("no fixture for kind %s", kind)
		}
		seq++
		machine := ""
		if fx.machine {
			machine = mid
		}
		raw, id := changeLine(t, seq, kind, machine, fx.fields)
		if !r.applyFeedItem(raw) {
			t.Fatalf("%s: the feed item was not applied", kind)
		}
		rec, ok := storedChange(r, id)
		if !ok || rec.kind != kind || rec.seq != seq {
			t.Fatalf("%s: stored change %+v (present %v), want kind %s at seq %d", kind, rec, ok, kind, seq)
		}
		msg := changeMessage(rec)
		switch {
		case isPolicyChange(kind):
			if msg.GetReduction() == nil || msg.GetRevocations() != nil {
				t.Fatalf("%s: wire message %v, want one Reduction", kind, msg)
			}
		case kind == accesschange.KindDeviceKey, kind == accesschange.KindSessionKey,
			kind == accesschange.KindGrantRevoked, kind == accesschange.KindGrantExpired:
			if msg.GetRevocations() == nil || msg.GetReduction() != nil {
				t.Fatalf("%s: wire message %v, want one Revocations", kind, msg)
			}
		default:
			if msg != nil {
				t.Fatalf("%s: sent a wire message %v, want none", kind, msg)
			}
		}
	}
}

// TestOldFeedKindsAreUnknown: the revocation and reduction kinds are gone. An item of either is not dispatched to any
// applier, so there is one path for access changes.
func TestOldFeedKindsAreUnknown(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(44)
	for _, kind := range []string{"revocation", "reduction"} {
		raw, _ := changeLine(t, 9000, kind, mid, map[string]any{"revocationKind": "grant", "grantId": uuidOf(45), "reductionKind": "disable_ssh"})
		if effects := r.dispatchFeed(feedHead{Seq: 9000, Kind: kind, MachineID: mid}, raw); len(effects) != 0 {
			t.Fatalf("old kind %s still has an applier", kind)
		}
	}
}

// TestClearedChangesLiftOnlyTheirOwnState: a cleared policy reduction leaves the replay, and a cleared user_disabled
// re-enables the user. A revoked key never becomes active again, so a cleared device key revocation lifts nothing.
func TestClearedChangesLiftOnlyTheirOwnState(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(46)
	user := uuidOf(47)
	clearedItem := func(seq uint64, id, kind string) []byte {
		raw, err := json.Marshal(map[string]any{"changeId": id, "changeKind": kind, "cleared": true, "seq": seq, "kind": accesschange.FeedKind})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	raw, redID := changeLine(t, 6001, accesschange.KindDisableSSH, mid, nil)
	r.applyFeedItem(raw)
	if n := len(r.dir.reductionsFor(mid)); n != 1 {
		t.Fatalf("reductions in force = %d, want 1", n)
	}
	r.applyFeedItem(clearedItem(6002, redID, accesschange.KindDisableSSH))
	if n := len(r.dir.reductionsFor(mid)); n != 0 {
		t.Fatalf("reductions in force after the cleared item = %d, want 0", n)
	}

	raw, disabledID := changeLine(t, 6003, accesschange.KindUserDisabled, "", map[string]any{"userId": user})
	r.applyFeedItem(raw)
	if !r.dir.userDisabled(user) {
		t.Fatal("user_disabled did not disable the user")
	}
	r.applyFeedItem(clearedItem(6004, disabledID, accesschange.KindUserDisabled))
	if r.dir.userDisabled(user) {
		t.Fatal("a cleared user_disabled left the user disabled")
	}

	raw, keyID := changeLine(t, 6005, accesschange.KindDeviceKey, "", map[string]any{"userId": user, "keyId": "sha256:stay-revoked", "revokedAtChainSeq": 1, "revokedAtHeadHash": "sha256:h"})
	r.applyFeedItem(raw)
	r.applyFeedItem(clearedItem(6006, keyID, accesschange.KindDeviceKey))
	r.dir.mu.RLock()
	revoked := r.dir.revokedKeys[memberKey{user, "sha256:stay-revoked"}]
	r.dir.mu.RUnlock()
	if !revoked {
		t.Fatal("a cleared device key revocation made the key active again")
	}
}

// TestWelcomeReplayCoversKeysGrantsAndReductions: the replay of a machine on Welcome carries its key and grant changes (the
// global key changes and its own grants) and its policy reductions, and no disabled user or removed machine.
func TestWelcomeReplayCoversKeysGrantsAndReductions(t *testing.T) {
	r := startRelay(t, nil)
	mid := uuidOf(48)
	other := uuidOf(49)
	fixtures := changeFixtures(mid, uuidOf(50), uuidOf(51), uuidOf(52))
	seq := uint64(7000)
	for _, kind := range accesschange.Kinds {
		seq++
		fx := fixtures[kind]
		machine := ""
		if fx.machine {
			machine = mid
		}
		raw, _ := changeLine(t, seq, kind, machine, fx.fields)
		r.applyFeedItem(raw)
	}
	// A grant of another machine is not replayed to this one.
	raw, _ := changeLine(t, seq+1, accesschange.KindGrantRevoked, other, map[string]any{"grantId": uuidOf(53)})
	r.applyFeedItem(raw)

	got := map[string]bool{}
	for _, rec := range r.dir.revocationsFor(mid) {
		got[rec.kind] = true
		if rec.machineID != "" && rec.machineID != mid {
			t.Fatalf("replay of another machine's change: %+v", rec)
		}
	}
	for _, kind := range []string{accesschange.KindDeviceKey, accesschange.KindSessionKey, accesschange.KindGrantRevoked, accesschange.KindGrantExpired} {
		if !got[kind] {
			t.Fatalf("replay misses %s", kind)
		}
	}
	for _, kind := range []string{accesschange.KindUserDisabled, accesschange.KindMachineRemoved} {
		if got[kind] {
			t.Fatalf("replay carries %s", kind)
		}
	}
	reds := r.dir.reductionsFor(mid)
	if len(reds) != 7 {
		t.Fatalf("replayed reductions = %d, want the seven policy kinds", len(reds))
	}
	for _, rd := range reds {
		if !isPolicyChange(rd.kind) {
			t.Fatalf("reduction replay carries %s", rd.kind)
		}
	}
}

// TestAdminRemovedCutsOnlyAdminStreams (PROTOCOL.md 12.28): a former administrator's streams under the "admin"
// pseudo-grant end on every machine; the same person's grant and owner streams, and other administrators, stay.
func TestAdminRemovedCutsOnlyAdminStreams(t *testing.T) {
	match := adminPipesOf("u1")
	for _, tc := range []struct {
		p    *pipe
		want bool
	}{
		{&pipe{userID: "u1", grantID: "admin", machineID: "m1"}, true},
		{&pipe{userID: "u1", grantID: "admin", machineID: "m2", kind: controlv1.StreamHeader_KIND_FORWARD}, true},
		{&pipe{userID: "u1", grantID: uuidOf(50), machineID: "m1"}, false},
		{&pipe{userID: "u1", grantID: "owner", machineID: "m1"}, false},
		{&pipe{userID: "u2", grantID: "admin", machineID: "m1"}, false},
	} {
		if got := match(tc.p); got != tc.want {
			t.Fatalf("pipe %s/%s: cut %v, want %v", tc.p.userID, tc.p.grantID, got, tc.want)
		}
	}
}

// TestTargetHeaderKeepsSSHAccount: the relay passes the SSH login account to the target unchanged, so the prologue the
// client bound matches (PROTOCOL.md 12.28), and it still replaces the requester and drops the target machine.
func TestTargetHeaderKeepsSSHAccount(t *testing.T) {
	h := &controlv1.StreamHeader{
		Kind: controlv1.StreamHeader_KIND_SSH, Port: 22, GrantId: "admin", SshAccount: "root", TargetMachineId: "m1",
		Requester: &controlv1.Requester{UserId: "forged", DeviceKeyId: "forged"},
	}
	got := targetHeader(h, "u1", "k1")
	if got.GetSshAccount() != "root" || got.GetTargetMachineId() != "" || got.GetRequester().GetUserId() != "u1" || got.GetGrantId() != "admin" {
		t.Fatalf("target header %v", got)
	}
}
