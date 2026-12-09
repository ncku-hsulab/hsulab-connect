//go:build !hsulab_connect_test

package api

// rosterGenesisOverrideAllowed is false in every build without the hsulab_connect_test tag, so a release binary can only
// accept the compiled-in adminroster.AdminRosterGenesis. Config.RosterGenesis is ignored (and logged) there.
const rosterGenesisOverrideAllowed = false
