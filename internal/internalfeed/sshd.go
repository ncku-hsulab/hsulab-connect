package internalfeed

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// MaxSshdAccounts caps the account list of one sshd_status report (the relay cuts at the same number).
const MaxSshdAccounts = 256

// MaxLoginAccounts caps the login account list of one sshd_status report (the daemon and the relay cut at the same
// number). The list is shown only to people who manage the machine (PROTOCOL.md 12.5).
const MaxLoginAccounts = 200

// SshdStatus is the stored form of an sshd_status report (machines.sshd_status, PROTOCOL.md 12.5).
type SshdStatus struct {
	Listening bool                 `json:"listening"`
	HostKeys  bool                 `json:"hostKeys"`
	Accounts  []SSHAccountPresence `json:"accounts"`
	// LoginAccounts are the machine's ordinary login accounts, sorted. They are stored only when the daemon listed
	// them (LoginAccountsReported); an older daemon sends neither field.
	LoginAccounts         []string `json:"loginAccounts,omitempty"`
	LoginAccountsReported bool     `json:"loginAccountsReported,omitempty"`
	// RootLogin is whether sshd's effective configuration lets root log in with a certificate: "allowed", "refused",
	// or empty when the daemon did not report it (older than v0.20.0, or sshd -T failed). Root logins for
	// administrators can be turned on only when it is "allowed".
	RootLogin string `json:"rootLogin,omitempty"`
}

// SSHAccountPresence says whether one would-be-mapped account name exists on the machine, and whether it is a
// system account the daemon never maps by default.
type SSHAccountPresence struct {
	Username string `json:"username"`
	Exists   bool   `json:"exists"`
	System   bool   `json:"system"`
}

// storeSshdStatus replaces the machine's sshd status. Names that fail the POSIX rule reject the report.
func (h *handler) storeSshdStatus(ctx context.Context, q *db.Queries, machineID uuid.UUID, it map[string]any) error {
	listening, ok1 := it["listening"].(bool)
	hostKeys, ok2 := it["hostKeys"].(bool)
	raw, ok3 := it["accounts"].([]any)
	if !ok1 || !ok2 || !ok3 || len(raw) > MaxSshdAccounts {
		return errBadReport
	}
	st := SshdStatus{Listening: listening, HostKeys: hostKeys, Accounts: make([]SSHAccountPresence, 0, len(raw))}
	for _, v := range raw {
		m, ok := v.(map[string]any)
		if !ok || !usernamePattern.MatchString(str(m, "username")) {
			return errBadReport
		}
		st.Accounts = append(st.Accounts, SSHAccountPresence{Username: str(m, "username"), Exists: okBool(m, "exists"), System: okBool(m, "system")})
	}
	reported, _ := it["loginAccountsReported"].(bool)
	if reported {
		logins, ok := loginAccountNames(it["loginAccounts"])
		if !ok {
			return errBadReport
		}
		st.LoginAccounts = logins
		st.LoginAccountsReported = true
	}
	switch root := str(it, "rootLogin"); root {
	case "", "allowed", "refused":
		st.RootLogin = root
	default:
		return errBadReport
	}
	at, err := time.Parse(time.RFC3339, str(it, "at"))
	if err != nil {
		at = time.Now()
	}
	body, err := json.Marshal(st)
	if err != nil {
		return errBadReport
	}
	_, err = q.SetMachineSshdStatus(ctx, db.SetMachineSshdStatusParams{
		ID: machineID, SshdStatus: body, At: pgtype.Timestamptz{Time: at.UTC(), Valid: true},
	})
	return err
}

// loginAccountNames reads the login account list of a report. Every name must pass the POSIX rule and the list is
// capped, like the account presence list: a bad list rejects the report rather than storing part of it.
func loginAccountNames(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	raw, ok := v.([]any)
	if !ok || len(raw) > MaxLoginAccounts {
		return nil, false
	}
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		name, ok := item.(string)
		if !ok || !usernamePattern.MatchString(name) {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}
