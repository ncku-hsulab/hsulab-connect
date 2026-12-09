//go:build hsulab_connect_test

package api_test

import (
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/api"
)

// These tests pin a roster genesis through Config.RosterGenesis. The override exists only in test builds
// (-tags hsulab_connect_test, see roster_genesis_override_test_build.go): a release binary ignores it.

// TestAdminRosterGenesisPin: with a pinned genesis (M4), a different genesis is refused with roster_pin_mismatch.
func TestAdminRosterGenesisPin(t *testing.T) {
	f := newPKFixtureOpts(t, func(c *api.Config) { c.RosterGenesis = "sha256-pinned-elsewhere" })
	alice := f.addUser("alice", true)
	rosterRoot(t, f, alice)
	setAdmins(t, f, alice)
	draft := rosterDraft(t, f, alice, alice)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "roster_pin_mismatch")
}

// TestPinnedGenesisWithoutRosterTrustsNobody (H-7): once a genesis is pinned, an empty roster table grants no administrator
// rights. The directory flag does not stand in for the roster, so a Portal administrator is refused on an admin route.
func TestPinnedGenesisWithoutRosterTrustsNobody(t *testing.T) {
	f := newPKFixtureOpts(t, func(c *api.Config) { c.RosterGenesis = "sha256-pinned-genesis" })
	admin := f.addUser("admin", true)
	status, body := f.do(http.MethodGet, "/api/v1/machines?scope=all", admin, nil)
	if status != http.StatusForbidden {
		t.Fatalf("scope=all with a pinned genesis and no roster: %d %s, want 403 (no fallback to the directory flag)", status, body)
	}
}
