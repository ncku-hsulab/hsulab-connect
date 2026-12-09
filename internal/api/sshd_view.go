package api

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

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
	// loginAccounts is nil unless the daemon listed them (an older daemon never does) and the caller manages the machine.
	var loginAccounts any
	if st.LoginAccountsReported && seesLoginAccounts(a) {
		names := st.LoginAccounts
		if names == nil {
			names = []string{}
		}
		loginAccounts = names
	}
	return map[string]any{
		"listening":     st.Listening,
		"hostKeys":      st.HostKeys,
		"accounts":      accounts,
		"loginAccounts": loginAccounts,
		// rootLogin is "allowed", "refused", or nil before a v0.20.0 daemon reported it.
		"rootLogin":  nilIfEmpty(st.RootLogin),
		"reportedAt": timeOrNil(a.machine.SshdStatusAt),
	}
}

// seesLoginAccounts reports whether the caller may see the machine's login account list (PROTOCOL.md 12.5): the
// owner, a signer of the machine's signed policy, and an administrator of a lab machine. Grantees and other
// administrators never see it; the list helps choose an account and is not an authorization.
func seesLoginAccounts(a access) bool {
	if a.owner || a.labAdmin() {
		return true
	}
	doc, ok := decodePolicy(a.machine.PolicyEnvelope)
	return ok && isSigner(doc, a.caller.UserID.String())
}

// isSigner reports whether userID is one of the signers the policy pins.
func isSigner(doc policy.MachinePolicy, userID string) bool {
	return slices.ContainsFunc(doc.Signers, func(sg policy.SignerChain) bool { return sg.UserID == userID })
}

// sshLoginJSON is MachineDetail.sshLogin and sshLogins. sshLogin is the accounts a certificate requested without an
// account would carry (defaultLogin), and whether they are the same-name default; nil when the caller has no SSH
// access. sshLogins lists every source separately (PROTOCOL.md 12.28), so a person who is both an administrator and a
// grantee sees where each account comes from. logins are all accounts of all sources.
func sshLoginJSON(a access, now time.Time) (any, []string, []map[string]any) {
	sources := []map[string]any{}
	if !a.owner && !a.hasPerm(permSSH) && !a.admin {
		return nil, nil, sources
	}
	doc, ok := decodePolicy(a.machine.PolicyEnvelope)
	if !ok {
		return nil, nil, sources
	}
	found := loginSources(a, doc, now)
	if len(found) == 0 {
		return nil, nil, sources
	}
	var all []string
	for _, src := range found {
		accounts := src.Accounts
		if accounts == nil {
			accounts = []string{}
		}
		all = append(all, accounts...)
		sources = append(sources, map[string]any{"source": src.Source, "grantId": src.GrantID, "accounts": accounts, "sameNameDefault": src.SameName})
	}
	login := defaultLogin(a, found)
	accounts := login.Accounts
	if accounts == nil {
		accounts = []string{}
	}
	return map[string]any{"accounts": accounts, "sameNameDefault": login.SameName}, dedupe(all), sources
}

// adminAccessJSON is MachineDetail.adminAccess: the four administrator controls read from the signed policy
// (policy.AdminAccessOf), whether sshd lets root log in, and the active reductions that override them. Shown to
// whoever may see the machine in full; it is a reading of the signed document, never an authorization.
func adminAccessJSON(a access) any {
	if !a.full {
		return nil
	}
	doc, ok := decodePolicy(a.machine.PolicyEnvelope)
	if !ok {
		return nil
	}
	ac := policy.AdminAccessOf(doc)
	var root any
	if len(a.machine.SshdStatus) > 0 {
		var st internalfeed.SshdStatus
		if json.Unmarshal(a.machine.SshdStatus, &st) == nil && st.RootLogin != "" {
			root = st.RootLogin
		}
	}
	return map[string]any{
		"sshEnabled": ac.SSH, "portalCert": doc.SSH.PortalCert, "accounts": ac.Accounts, "root": ac.Root,
		"forward": ac.Forward, "rootLogin": root,
	}
}
