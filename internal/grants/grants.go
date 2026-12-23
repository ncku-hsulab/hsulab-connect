// Package grants compares the grants one person holds on one machine (PROTOCOL.md 12.29). An approved request for a later
// end adds a second signed grant next to the older one. These rules make the two read, end and get chosen as one share.
// They decide nothing about access: a machine checks each signed grant on its own.
package grants

import (
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

const permSSH = "SSH"

// Active is true when the grant is not revoked and not expired.
func Active(g db.MachineGrant, now time.Time) bool {
	return !g.RevokedAt.Valid && (!g.ExpiresAt.Valid || g.ExpiresAt.Time.After(now))
}

// endsNoEarlier compares two end times. A null end never comes.
func endsNoEarlier(a, b pgtype.Timestamptz) bool {
	return !a.Valid || (b.Valid && !a.Time.Before(b.Time))
}

// follows reports whether later is an access request's grant (only those are bound to a device) that the same person got
// after earlier on the same machine.
func follows(later, earlier db.MachineGrant) bool {
	return later.DeviceKeyID.Valid && later.ID != earlier.ID && later.MachineID == earlier.MachineID &&
		later.GranteeUserID.Valid && later.GranteeUserID == earlier.GranteeUserID &&
		later.CreatedAt.Time.After(earlier.CreatedAt.Time)
}

// Extends reports whether later continues earlier: it follows earlier, shares a permission with it and ends no earlier.
func Extends(later, earlier db.MachineGrant) bool {
	return follows(later, earlier) && endsNoEarlier(later.ExpiresAt, earlier.ExpiresAt) &&
		slices.ContainsFunc(earlier.Permissions, func(p string) bool { return slices.Contains(later.Permissions, p) })
}

// addsNothing reports whether g was approved for less than its person already had: earlier outlasts it and gives the
// same rights on the same device. That happens when a signer shortens a request.
func addsNothing(g, earlier db.MachineGrant) bool {
	return follows(g, earlier) && Within(g, earlier) && !endsNoEarlier(g.ExpiresAt, earlier.ExpiresAt) &&
		(!earlier.DeviceKeyID.Valid || earlier.DeviceKeyID == g.DeviceKeyID)
}

// hides reports whether lists show by and leave g out.
func hides(by, g db.MachineGrant) bool {
	return addsNothing(g, by) || (Extends(by, g) && Within(g, by) && by.DeviceKeyID == g.DeviceKeyID)
}

// Within reports whether g gives no permission and no SSH account that by does not give.
func Within(g, by db.MachineGrant) bool {
	if !subset(g.Permissions, by.Permissions) {
		return false
	}
	// An SSH grant without accounts is not narrowed to any: it contains every other, and only another such grant contains it.
	if slices.Contains(by.Permissions, permSSH) && len(by.SshAccounts) == 0 {
		return true
	}
	if slices.Contains(g.Permissions, permSSH) && len(g.SshAccounts) == 0 {
		return false
	}
	return subset(g.SshAccounts, by.SshAccounts)
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(b, x) })
}

// EndedWith returns the active grants that end when g is revoked: the ones that extend g, the ones g extends and fully
// contains, and every grant the lists hide behind an ended one. Without them the person would keep what the revocation
// takes away, or a hidden grant would come back.
func EndedWith(all []db.MachineGrant, g db.MachineGrant, now time.Time) []db.MachineGrant {
	ended := []db.MachineGrant{g}
	add := func(with func(o db.MachineGrant) bool) {
		for _, o := range all {
			if Active(o, now) && with(o) && !slices.ContainsFunc(ended, func(e db.MachineGrant) bool { return e.ID == o.ID }) {
				ended = append(ended, o)
			}
		}
	}
	add(func(o db.MachineGrant) bool { return Extends(o, g) || (Extends(g, o) && Within(o, g)) })
	for i := 0; i < len(ended); i++ {
		add(func(o db.MachineGrant) bool { return hides(ended[i], o) })
	}
	return ended[1:]
}

// Listed drops the active grants that add nothing to another active one: an extension on the same device contains them,
// or they were approved for less than the person already had. A grant that works on more devices than its extension
// stays, because it still says something the extension does not.
func Listed(all []db.MachineGrant, now time.Time) []db.MachineGrant {
	return slices.DeleteFunc(slices.Clone(all), func(g db.MachineGrant) bool {
		return Active(g, now) && slices.ContainsFunc(all, func(o db.MachineGrant) bool { return Active(o, now) && hides(o, g) })
	})
}

// StandsFor reports whether by can be used wherever g can, right now, with the same rights. Both are live grants. A grant
// that works on every device stands for a device-bound one. Between two grants for the same devices the one that lasts
// longer does.
func StandsFor(by, g db.MachineGrant) bool {
	if by.ID == g.ID || by.MachineID != g.MachineID || !by.GranteeUserID.Valid || by.GranteeUserID != g.GranteeUserID || !Within(g, by) {
		return false
	}
	if by.DeviceKeyID != g.DeviceKeyID {
		return !by.DeviceKeyID.Valid
	}
	if endsNoEarlier(by.ExpiresAt, g.ExpiresAt) && endsNoEarlier(g.ExpiresAt, by.ExpiresAt) {
		// Two equal grants: one of them stands for the other, always the same one.
		return !Within(by, g) || by.ID.String() < g.ID.String()
	}
	return endsNoEarlier(by.ExpiresAt, g.ExpiresAt)
}

// End is when the access g gives ends, the active extensions that contain it included. An extension of only some of its
// permissions does not count: the others still end with g. An invalid time means never.
func End(all []db.MachineGrant, g db.MachineGrant, now time.Time) pgtype.Timestamptz {
	end := g.ExpiresAt
	for _, o := range all {
		if Active(o, now) && Extends(o, g) && Within(g, o) && endsNoEarlier(o.ExpiresAt, end) {
			end = o.ExpiresAt
		}
	}
	return end
}

// Continued reports whether the end of g is not the one to tell the person: another grant with the same rights outlasted
// it, or an extension was revoked together with it.
func Continued(all []db.MachineGrant, g db.MachineGrant) bool {
	return slices.ContainsFunc(all, func(o db.MachineGrant) bool {
		if !endsNoEarlier(ended(o), ended(g)) {
			return false
		}
		together := g.RevokedAt.Valid && o.RevokedAt.Valid && o.RevokedAt.Time.Equal(g.RevokedAt.Time)
		return addsNothing(g, o) || (Extends(o, g) && (Within(g, o) || together))
	})
}

// ended is when a grant stopped or will stop: its revocation or its expiry, whichever is first.
func ended(g db.MachineGrant) pgtype.Timestamptz {
	if g.RevokedAt.Valid && endsNoEarlier(g.ExpiresAt, g.RevokedAt) {
		return g.RevokedAt
	}
	return g.ExpiresAt
}

// Preferred picks the grant a stream or a certificate names, among grants that all give the wanted permission. It must
// work on the device: not bound, or bound to device (uuid.Nil when the device is not known). Then it should allow the SSH
// account ("" when none is asked for), then name the person rather than a role (a machine needs a fresh directory for
// those), then last longest. ok is false for an empty list.
func Preferred(candidates []db.MachineGrant, device uuid.UUID, account string) (best db.MachineGrant, ok bool) {
	rank := func(g db.MachineGrant) int {
		n := 0
		if !g.DeviceKeyID.Valid || (device != uuid.Nil && g.DeviceKeyID.UUID == device) {
			n += 4
		}
		if account == "" || len(g.SshAccounts) == 0 || slices.Contains(g.SshAccounts, account) {
			n += 2
		}
		if g.GranteeUserID.Valid {
			n++
		}
		return n
	}
	for _, g := range candidates {
		if !ok || rank(g) > rank(best) || (rank(g) == rank(best) && endsNoEarlier(g.ExpiresAt, best.ExpiresAt)) {
			best, ok = g, true
		}
	}
	return best, ok
}
