package adminroster

// AdminRosterGenesis is the hash of the version-1 administrator roster that hsulabd pins in its release (the same
// value). It is empty until the genesis is fixed. When it is set, Connect refuses a genesis whose hash differs
// (roster_pin_mismatch), and it checks the stored chain against it at startup.
const AdminRosterGenesis = ""
