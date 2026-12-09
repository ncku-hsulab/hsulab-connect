package internalfeed

import (
	"context"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// MaxLedgerAccounts caps one account ledger report. A machine creates accounts only on request.
const MaxLedgerAccounts = 500

// usernamePattern mirrors the POSIX account rule of PROTOCOL.md section 2.
var usernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// storeLocalAccounts stores a full account ledger reported by the daemon (type local_accounts). The
// report is complete: an account that is missing from it is retired. Accounts that fail the POSIX
// rule are rejected as a whole, so a partial ledger is never stored.
func (h *handler) storeLocalAccounts(ctx context.Context, q *db.Queries, machineID uuid.UUID, it map[string]any) error {
	raw, ok := it["accounts"].([]any)
	if !ok || len(raw) > MaxLedgerAccounts {
		return errBadReport
	}
	type account struct {
		username string
		forUser  uuid.UUID
		created  time.Time
		groups   []string
		home     pgtype.Int8
	}
	accounts := make([]account, 0, len(raw))
	keep := make([]string, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			return errBadReport
		}
		name := str(m, "username")
		if !usernamePattern.MatchString(name) {
			return errBadReport
		}
		forUser, err := uuid.Parse(str(m, "forUserId"))
		if err != nil {
			return errBadReport
		}
		created, err := time.Parse(time.RFC3339, str(m, "createdAt"))
		if err != nil {
			return errBadReport
		}
		acc := account{username: name, forUser: forUser, created: created.UTC()}
		if groups, ok := m["groups"].([]any); ok {
			for _, g := range groups {
				if s, ok := g.(string); ok && usernamePattern.MatchString(s) {
					acc.groups = append(acc.groups, s)
				}
			}
		}
		if n, ok := m["homeBytes"].(float64); ok && n >= 0 {
			acc.home = pgtype.Int8{Int64: int64(n), Valid: true}
		}
		accounts = append(accounts, acc)
		keep = append(keep, name)
	}
	for _, acc := range accounts {
		if acc.groups == nil {
			acc.groups = []string{}
		}
		if err := q.UpsertLocalAccount(ctx, db.UpsertLocalAccountParams{
			MachineID: machineID, Username: acc.username, ForUserID: acc.forUser,
			CreatedAt: pgtype.Timestamptz{Time: acc.created, Valid: true}, Groups: acc.groups, HomeBytes: acc.home,
		}); err != nil {
			return err
		}
	}
	_, err := q.RetireLocalAccountsNotIn(ctx, db.RetireLocalAccountsNotInParams{MachineID: machineID, Keep: keep})
	return err
}

// storeSession keeps one relay-reported session (type session). It is written when the data stream
// ends; a report for a session ID that exists updates the end time and byte counts. Sessions older than
// 30 days are removed by the retention job.
func (h *handler) storeSession(ctx context.Context, q *db.Queries, machineID uuid.UUID, it map[string]any) error {
	id, err := uuid.Parse(str(it, "sessionId"))
	if err != nil {
		return errBadReport
	}
	kind := str(it, "kind")
	if kind != "SSH" && kind != "FORWARD" && kind != "ROUTE" {
		return errBadReport
	}
	started, err := time.Parse(time.RFC3339, str(it, "startedAt"))
	if err != nil {
		return errBadReport
	}
	arg := db.UpsertMachineSessionParams{
		ID: id, MachineID: machineID, Kind: kind,
		StartedAt: pgtype.Timestamptz{Time: started.UTC(), Valid: true},
		BytesIn:   nonNegativeInt(it, "bytesIn"), BytesOut: nonNegativeInt(it, "bytesOut"),
	}
	if svc := str(it, "service"); svc != "" {
		arg.Service = pgtype.Text{String: svc, Valid: true}
	}
	if ended, err := time.Parse(time.RFC3339, str(it, "endedAt")); err == nil {
		arg.EndedAt = pgtype.Timestamptz{Time: ended.UTC(), Valid: true}
	}
	if u, err := uuid.Parse(str(it, "userId")); err == nil {
		arg.UserID = uuid.NullUUID{UUID: u, Valid: true}
	}
	if k := str(it, "deviceKeyId"); k != "" {
		arg.DeviceKeyID = pgtype.Text{String: k, Valid: true}
	}
	if g := str(it, "grantId"); g != "" {
		arg.GrantID = pgtype.Text{String: g, Valid: true}
	}
	// account is the local account an SSH tunnel was bound to (PROTOCOL.md 12.28); an unbound tunnel has none.
	if acc := str(it, "account"); acc != "" {
		if kind != "SSH" || !usernamePattern.MatchString(acc) {
			return errBadReport
		}
		arg.Account = pgtype.Text{String: acc, Valid: true}
	}
	return q.UpsertMachineSession(ctx, arg)
}

// nonNegativeInt reads a byte count, clamping anything that is not a non-negative number to zero.
func nonNegativeInt(m map[string]any, key string) int64 {
	n, ok := m[key].(float64)
	if !ok || n < 0 {
		return 0
	}
	return int64(n)
}
