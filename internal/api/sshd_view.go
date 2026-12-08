package api

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

// sshdJSON is MachineDetail.sshd: the daemon's latest sshd report (PROTOCOL.md 12.5), or nil before the
// first one. The owner and administrators see every reported account; anyone else sees only the accounts
// they may log in as (logins), so the list does not tell members which names other people use.
func sshdJSON(a access, logins []string) any {
	if len(a.machine.SshdStatus) == 0 {
		return nil
	}
	var st internalfeed.SshdStatus
	if err := json.Unmarshal(a.machine.SshdStatus, &st); err != nil {
		return nil
	}
	accounts := make([]map[string]any, 0, len(st.Accounts))
	for _, acc := range st.Accounts {
		if !a.owner && !a.admin && !slices.Contains(logins, acc.Username) {
			continue
		}
		accounts = append(accounts, map[string]any{"username": acc.Username, "exists": acc.Exists, "system": acc.System})
	}
	return map[string]any{
		"listening":  st.Listening,
		"hostKeys":   st.HostKeys,
		"accounts":   accounts,
		"reportedAt": timeOrNil(a.machine.SshdStatusAt),
	}
}

// sshLoginJSON is MachineDetail.sshLogin: the accounts the caller's Portal certificate would carry
// (principalsFor), and whether they are the same-name default. nil when the caller has no SSH access.
func sshLoginJSON(a access, now time.Time) (any, []string) {
	if !a.owner && !a.hasPerm(permSSH) && !a.labAdmin() {
		return nil, nil
	}
	doc, ok := decodePolicy(a.machine.PolicyEnvelope)
	if !ok {
		return nil, nil
	}
	login := principalsFor(a.caller, doc, a.grants, a.owner, now)
	if admin, ok := adminLogin(a, doc); ok {
		login = admin
	} else if !a.owner && !a.hasPerm(permSSH) {
		return nil, nil
	}
	accounts := login.Accounts
	if accounts == nil {
		accounts = []string{}
	}
	return map[string]any{"accounts": accounts, "sameNameDefault": login.SameName}, accounts
}
