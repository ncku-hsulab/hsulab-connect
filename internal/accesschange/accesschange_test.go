package accesschange_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// countRows runs a count query with the arguments and returns the result.
func countRows(t *testing.T, st *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

// feedPayloadOf reads the payload of the feed item with seq.
func feedPayloadOf(t *testing.T, st *store.Store, seq int64) map[string]any {
	t.Helper()
	var raw []byte
	if err := st.Pool().QueryRow(context.Background(), "SELECT payload FROM feed_items WHERE seq = $1", seq).Scan(&raw); err != nil {
		t.Fatalf("read feed item %d: %v", seq, err)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("decode feed item %d: %v", seq, err)
	}
	return p
}

// changeCases is one valid change of every kind. The regression test records each one.
func changeCases(machine, grantee uuid.UUID) map[string]accesschange.Change {
	return map[string]accesschange.Change{
		accesschange.KindDeviceKey:      {UserID: uuid.New(), KeyID: "sha256:device-1", ChainSeq: 2, HeadHash: "sha256:head", Reason: "reset"},
		accesschange.KindSessionKey:     {UserID: uuid.New(), KeyID: "sha256:session-1", ChainSeq: 3, HeadHash: "sha256:head", Reason: "closed"},
		accesschange.KindGrantRevoked:   {MachineID: machine, GrantID: uuid.New()},
		accesschange.KindGrantExpired:   {MachineID: machine, GrantID: uuid.New()},
		accesschange.KindUserDisabled:   {UserID: grantee},
		accesschange.KindAdminRemoved:   {UserID: grantee},
		accesschange.KindMachineRemoved: {MachineID: machine},

		accesschange.KindDisableSSH:           {MachineID: machine},
		accesschange.KindDisablePortalCert:    {MachineID: machine},
		accesschange.KindRemoveService:        {MachineID: machine, Target: "jupyter"},
		accesschange.KindUnpublishRoute:       {MachineID: machine, Target: "jupyter"},
		accesschange.KindDisableAdmins:        {MachineID: machine},
		accesschange.KindDisableSharedServer:  {MachineID: machine},
		accesschange.KindRemoveGranteeAccount: {MachineID: machine, Target: grantee.String() + ":alice"},
	}
}

// TestEveryKindIsOneFeedItem: every change kind is recorded as exactly one row and exactly one feed item of kind
// access_change, and that item names the kind (changeKind). The snapshot then carries it, except a removed machine.
func TestEveryKindIsOneFeedItem(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	q := st.Queries()
	machine := storetest.SeedMachine(t, st, "gpu1")
	grantee := uuid.New()
	cases := changeCases(machine, grantee)
	if len(cases) != len(accesschange.Kinds) {
		t.Fatalf("%d cases for %d kinds", len(cases), len(accesschange.Kinds))
	}

	recorded := map[string]accesschange.Recorded{}
	for _, kind := range accesschange.Kinds {
		c, ok := cases[kind]
		if !ok {
			t.Fatalf("no case for kind %s", kind)
		}
		c.Kind = kind
		before := countRows(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change'")
		rec, err := accesschange.Record(ctx, q, c)
		if err != nil {
			t.Fatalf("record %s: %v", kind, err)
		}
		recorded[kind] = rec
		if after := countRows(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change'"); after != before+1 {
			t.Fatalf("%s: access_change feed items went from %d to %d, want one more", kind, before, after)
		}
		p := feedPayloadOf(t, st, rec.Seq)
		if p["changeKind"] != kind || p["changeId"] != rec.ID.String() {
			t.Fatalf("%s: feed item payload %v does not name the kind and the change ID", kind, p)
		}
		if n := countRows(t, st, "SELECT count(*) FROM access_changes WHERE id = $1 AND feed_seq = $2 AND kind = $3", rec.ID, rec.Seq, kind); n != 1 {
			t.Fatalf("%s: %d matching rows, want one", kind, n)
		}
	}

	// The snapshot carries every change in force (a removed machine is state of its machine_key item, not a change).
	rows, err := q.ListActiveAccessChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int64{}
	for _, row := range rows {
		item := accesschange.SnapshotItem(row)
		if item["kind"] != accesschange.FeedKind || item["seq"] != row.FeedSeq {
			t.Fatalf("snapshot item %v: want kind %s at its feed seq %d", item, accesschange.FeedKind, row.FeedSeq)
		}
		seen[row.Kind] = row.FeedSeq
	}
	for _, kind := range accesschange.Kinds {
		_, in := seen[kind]
		if kind == accesschange.KindMachineRemoved {
			if in {
				t.Fatalf("snapshot carries %s, which is state of the machine_key item", kind)
			}
			continue
		}
		if !in {
			t.Fatalf("snapshot does not carry %s", kind)
		}
		if seen[kind] != recorded[kind].Seq {
			t.Fatalf("snapshot seq of %s = %d, want its feed seq %d", kind, seen[kind], recorded[kind].Seq)
		}
	}
}

// TestClearedPolicyReductionIsOneClearedItem: clearing a policy reduction feeds one cleared item of the same kind.
func TestClearedPolicyReductionIsOneClearedItem(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	machine := storetest.SeedMachine(t, st, "gpu2")
	made := time.Now().Add(-time.Hour)
	rec, err := accesschange.Record(ctx, st.Queries(), accesschange.Change{
		Kind: accesschange.KindDisableSSH, MachineID: machine, ServerTime: made,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A reduction accepted after the version is not cleared by it, whatever the times say (S1, PROTOCOL.md 12.20).
	later, err := accesschange.Record(ctx, st.Queries(), accesschange.Change{
		Kind: accesschange.KindDisableAdmins, MachineID: machine, ServerTime: made,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := countRows(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change'")
	if err := accesschange.ClearPolicyReductions(ctx, st.Queries(), machine, later.Seq); err != nil {
		t.Fatal(err)
	}
	if after := countRows(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change'"); after != before+1 {
		t.Fatalf("clearing fed %d items, want one", after-before)
	}
	var seq int64
	if err := st.Pool().QueryRow(ctx, "SELECT max(seq) FROM feed_items WHERE kind = 'access_change'").Scan(&seq); err != nil {
		t.Fatal(err)
	}
	p := feedPayloadOf(t, st, seq)
	if p["changeKind"] != accesschange.KindDisableSSH || p["changeId"] != rec.ID.String() || p["cleared"] != true {
		t.Fatalf("cleared item %v: want the same kind and change, cleared", p)
	}
	if n := countRows(t, st, "SELECT count(*) FROM access_changes WHERE id = $1 AND cleared_at IS NOT NULL", rec.ID); n != 1 {
		t.Fatalf("the change is not cleared")
	}
	if n := countRows(t, st, "SELECT count(*) FROM access_changes WHERE id = $1 AND cleared_at IS NULL", later.ID); n != 1 {
		t.Fatalf("a reduction accepted after the version was cleared")
	}
}

// TestExpireGrantsRecordsEachGrantOnce: a grant whose time passed is recorded once, a grant that is revoked or still in
// time is not, and a second run records nothing.
func TestExpireGrantsRecordsEachGrantOnce(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	machine := storetest.SeedMachine(t, st, "gpu3")
	insert := func(expiresIn time.Duration, revoked bool) uuid.UUID {
		id := uuid.New()
		var revokedBy *uuid.UUID
		var revokedAt *time.Time
		if revoked {
			by := uuid.New()
			now := time.Now()
			revokedBy, revokedAt = &by, &now
		}
		if _, err := st.Pool().Exec(ctx, `INSERT INTO machine_grants
			(id, machine_id, grantee_user_id, permissions, expires_at, policy_version, revoked_at, revoked_by_id)
			VALUES ($1, $2, $3, ARRAY['VIEW'], $4, 1, $5, $6)`,
			id, machine, uuid.New(), time.Now().Add(expiresIn), revokedAt, revokedBy); err != nil {
			t.Fatal(err)
		}
		return id
	}
	expired := insert(-time.Minute, false)
	inTime := insert(time.Hour, false)
	revokedBefore := insert(-time.Minute, true)

	n, err := accesschange.ExpireGrants(ctx, st.Queries(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("recorded %d expiries, want 1", n)
	}
	if got := countRows(t, st, "SELECT count(*) FROM access_changes WHERE kind = 'grant_expired' AND grant_id = $1", expired); got != 1 {
		t.Fatalf("expired grant recorded %d times, want 1", got)
	}
	for _, id := range []uuid.UUID{inTime, revokedBefore} {
		if got := countRows(t, st, "SELECT count(*) FROM access_changes WHERE kind = 'grant_expired' AND grant_id = $1", id); got != 0 {
			t.Fatalf("grant %s recorded as expired %d times, want 0", id, got)
		}
	}
	if n, err := accesschange.ExpireGrants(ctx, st.Queries(), time.Now()); err != nil || n != 0 {
		t.Fatalf("second run recorded %d (err %v), want 0", n, err)
	}
}

// TestRecordRefusesIncompleteChanges: a change that names too little is refused before anything is written, so a caller
// cannot make a reduction without its key, grant, user or machine. Record checks first and does not touch the database.
func TestRecordRefusesIncompleteChanges(t *testing.T) {
	cases := map[string]accesschange.Change{
		"unknown kind":                {Kind: "reboot"},
		"device key without reason":   {Kind: accesschange.KindDeviceKey, UserID: uuid.New(), KeyID: "sha256:k"},
		"device key without key":      {Kind: accesschange.KindDeviceKey, UserID: uuid.New(), Reason: "reset"},
		"device key without member":   {Kind: accesschange.KindDeviceKey, KeyID: "sha256:k", Reason: "reset"},
		"browser key without member":  {Kind: accesschange.KindSessionKey, KeyID: "sha256:s"},
		"grant without machine":       {Kind: accesschange.KindGrantRevoked, GrantID: uuid.New()},
		"user without user":           {Kind: accesschange.KindUserDisabled},
		"global key names a machine":  {Kind: accesschange.KindSessionKey, UserID: uuid.New(), KeyID: "sha256:s", MachineID: uuid.New()},
		"policy kind without machine": {Kind: accesschange.KindDisableSSH},
		"signed document on a grant":  {Kind: accesschange.KindGrantRevoked, GrantID: uuid.New(), MachineID: uuid.New(), Envelope: []byte("{}")},
	}
	for name, c := range cases {
		if _, err := accesschange.Record(context.Background(), nil, c); err == nil {
			t.Errorf("%s: Record accepted it", name)
		}
	}
}

// TestCheckReductionRules: the owner's reduction request is checked here, once, for every policy kind.
func TestCheckReductionRules(t *testing.T) {
	grantee := uuid.New().String()
	ok := map[string]string{
		accesschange.KindDisableSSH:           "",
		accesschange.KindRemoveService:        "jupyter",
		accesschange.KindRemoveGranteeAccount: grantee + ":alice",
	}
	for kind, target := range ok {
		if code, msg := accesschange.CheckReduction(kind, target); code != "" {
			t.Errorf("%s %q refused: %s %s", kind, target, code, msg)
		}
	}
	refused := map[string]string{
		accesschange.KindDisableSSH:           "x",
		accesschange.KindRemoveService:        "Not A Name",
		accesschange.KindRemoveGranteeAccount: "no-colon",
		accesschange.KindDeviceKey:            "",
	}
	for kind, target := range refused {
		if code, _ := accesschange.CheckReduction(kind, target); code == "" {
			t.Errorf("%s %q accepted", kind, target)
		}
	}
}
