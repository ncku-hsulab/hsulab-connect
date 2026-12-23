package accessview

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestOneShare: a person's share and its device-bound extension give one entry at a time, the one every device can use
// first. Role grants and other devices keep theirs.
func TestOneShare(t *testing.T) {
	now := time.Now()
	machine, person := uuid.New(), uuid.NullUUID{UUID: uuid.New(), Valid: true}
	grant := func(left time.Duration, device uuid.NullUUID) db.MachineGrant {
		return db.MachineGrant{
			ID: uuid.New(), MachineID: machine, GranteeUserID: person, DeviceKeyID: device, Permissions: []string{"FORWARD"},
			ExpiresAt: pgtype.Timestamptz{Time: now.Add(left), Valid: true},
		}
	}
	laptop, desktop := uuid.NullUUID{UUID: uuid.New(), Valid: true}, uuid.NullUUID{UUID: uuid.New(), Valid: true}
	shared, first, second := grant(time.Hour, uuid.NullUUID{}), grant(24*time.Hour, laptop), grant(48*time.Hour, laptop)
	other := grant(24*time.Hour, desktop)
	role := grant(time.Hour, uuid.NullUUID{})
	role.GranteeUserID, role.GranteeRoleID = uuid.NullUUID{}, uuid.NullUUID{UUID: uuid.New(), Valid: true}
	first.Permissions, second.Permissions = []string{"FORWARD", "SSH"}, []string{"FORWARD", "SSH"} // adding SSH mounts nothing twice
	all := []db.MachineGrant{shared, first, second, other, role}
	check := func(at time.Time, want ...db.MachineGrant) {
		t.Helper()
		got := oneShare(all, at)
		if len(got) != len(want) {
			t.Fatalf("%d entries, want %d", len(got), len(want))
		}
		for i := range want {
			if got[i].ID != want[i].ID {
				t.Fatalf("entry %d is another grant", i)
			}
		}
	}
	check(now, shared, role)
	check(now.Add(2*time.Hour), second, other)
	check(now.Add(30*time.Hour), second)
}
