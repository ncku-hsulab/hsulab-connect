//go:build hsulab_connect_test

package api

// rosterGenesisOverrideAllowed lets tests pin a genesis through Config.RosterGenesis. Only the test build (-tags
// hsulab_connect_test, set by `mise run test` and the lint task) compiles this value; release builds never do.
const rosterGenesisOverrideAllowed = true
