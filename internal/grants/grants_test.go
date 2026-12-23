package grants

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

var (
	now     = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	machine = uuid.New()
	person  = uuid.New()
	laptop  = uuid.New()
	desktop = uuid.New()
)

func at(d time.Duration) pgtype.Timestamptz { return pgtype.Timestamptz{Time: now.Add(d), Valid: true} }

// grant is one of person's grants, created age ago and ending in left (0: never), bound to device unless it is uuid.Nil.
func grant(age, left time.Duration, device uuid.UUID, accounts []string, perms ...string) db.MachineGrant {
	g := db.MachineGrant{
		ID: uuid.New(), MachineID: machine, GranteeUserID: uuid.NullUUID{UUID: person, Valid: true}, Permissions: perms,
		SshAccounts: accounts, DeviceKeyID: uuid.NullUUID{UUID: device, Valid: device != uuid.Nil}, CreatedAt: at(-age),
	}
	if left != 0 {
		g.ExpiresAt = at(left)
	}
	return g
}

func TestExtends(t *testing.T) {
	old := grant(2*time.Hour, time.Hour, uuid.Nil, nil, "VIEW", "FORWARD")
	other := grant(time.Hour, 5*time.Hour, laptop, nil, "FORWARD")
	other.GranteeUserID.UUID = uuid.New()
	for name, c := range map[string]struct {
		later db.MachineGrant
		want  bool
	}{
		"longer":           {grant(time.Hour, 5*time.Hour, laptop, nil, "FORWARD"), true},
		"permanent":        {grant(time.Hour, 0, laptop, nil, "FORWARD"), true},
		"shorter":          {grant(time.Hour, time.Minute, laptop, nil, "FORWARD"), false},
		"no request":       {grant(time.Hour, 5*time.Hour, uuid.Nil, nil, "FORWARD"), false},
		"other permission": {grant(time.Hour, 5*time.Hour, laptop, nil, "SSH"), false},
		"earlier":          {grant(3*time.Hour, 5*time.Hour, laptop, nil, "FORWARD"), false},
		"someone else":     {other, false},
	} {
		if got := Extends(c.later, old); got != c.want {
			t.Errorf("%s: Extends = %v, want %v", name, got, c.want)
		}
	}
}

// TestPreferred: a grant this device cannot use never replaces one it can, and among equals the longest wins.
func TestPreferred(t *testing.T) {
	every := grant(2*time.Hour, time.Hour, uuid.Nil, []string{"alice"}, "SSH")
	bound := grant(time.Hour, 5*time.Hour, laptop, []string{"alice"}, "SSH")
	root := grant(time.Minute, time.Hour, uuid.Nil, []string{"root"}, "SSH")
	all := []db.MachineGrant{every, bound, root}
	for name, c := range map[string]struct {
		device  uuid.UUID
		account string
		want    db.MachineGrant
	}{
		"unknown device": {uuid.Nil, "alice", every},
		"other device":   {desktop, "alice", every},
		"bound device":   {laptop, "alice", bound},
		"other account":  {laptop, "root", root},
	} {
		if got, ok := Preferred(all, c.device, c.account); !ok || got.ID != c.want.ID {
			t.Errorf("%s: got %v", name, got)
		}
	}
	if _, ok := Preferred(nil, laptop, ""); ok {
		t.Error("an empty list has no preferred grant")
	}
}

func TestStandsForIsNeverMutual(t *testing.T) {
	every := grant(2*time.Hour, time.Hour, uuid.Nil, nil, "FORWARD")
	bound := grant(time.Hour, 5*time.Hour, laptop, nil, "FORWARD")
	same := bound
	same.ID = uuid.New()
	more := grant(time.Hour, 5*time.Hour, laptop, nil, "FORWARD", "VIEW")
	if !StandsFor(every, bound) || StandsFor(bound, every) {
		t.Error("the grant for every device stands for the bound one, not the reverse")
	}
	if StandsFor(bound, same) == StandsFor(same, bound) {
		t.Error("exactly one of two equal grants stands for the other")
	}
	if StandsFor(every, more) || !StandsFor(more, bound) || StandsFor(bound, more) {
		t.Error("a grant with fewer permissions never stands for one with more")
	}
}

func TestContinued(t *testing.T) {
	old := grant(3*time.Hour, -time.Hour, uuid.Nil, nil, "FORWARD")
	ext := grant(2*time.Hour, 5*time.Hour, laptop, nil, "FORWARD")
	if !Continued([]db.MachineGrant{old, ext}, old) || Continued([]db.MachineGrant{old, ext}, ext) {
		t.Error("only the older grant is continued")
	}
	// Both revoked at once: the extension tells the end, the older grant does not repeat it.
	old.ExpiresAt, old.RevokedAt, ext.RevokedAt = at(time.Hour), at(0), at(0)
	if !Continued([]db.MachineGrant{old, ext}, old) || Continued([]db.MachineGrant{old, ext}, ext) {
		t.Error("a joint revocation is told once")
	}
	ext.RevokedAt, old.RevokedAt = at(-time.Hour), pgtype.Timestamptz{}
	if Continued([]db.MachineGrant{old, ext}, old) {
		t.Error("an extension that ended first continues nothing")
	}
}
