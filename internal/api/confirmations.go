package api

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// accountConfirmTTL is how long a shared-server account confirmation stays valid (PROTOCOL.md 12.1a, I3).
const accountConfirmTTL = 2 * time.Minute

// accountNamePattern is the POSIX account name rule of PROTOCOL.md section 2.
var accountNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// confirmationAllowed checks that the caller may ask for account on this machine right now: the account is
// mapped to the caller (accountMap, narrowed by the caller's grant), shared-server mode is on in the signed
// policy, and no reduction overlay turns it off. It returns the grant ID the account is mapped through.
func (s *Server) confirmationAllowed(ctx context.Context, q *db.Queries, a access, p principal, account string) (string, error) {
	grants, err := q.ListGrantsForMachine(ctx, a.machine.ID)
	if err != nil {
		return "", internalErr(err)
	}
	_, doc, err := s.currentState(ctx, q, a.machine, grants)
	if err != nil {
		return "", err
	}
	reds, err := activeReductions(ctx, q, a.machine.ID)
	if err != nil {
		return "", err
	}
	foldReductionsIntoPolicy(&doc, reds)
	if !doc.SSH.SharedServer.Enabled {
		return "", unprocessable("shared_server_disabled", "shared-server mode is off for this machine")
	}
	// Explicit mappings only: the same-name default never creates an account.
	login := mappedPrincipals(p, doc, grants, a.owner, s.now())
	if !slices.Contains(login.Accounts, account) {
		return "", forbidden("account_not_mapped")
	}
	return login.GrantID, nil
}

// postAccountConfirmation handles POST /machines/{id}/account-confirmations {account, pending?}. The caller asks
// for one shared-server account. With pending false (default) the request is relayed at once, as status
// approved. With pending true it waits for POST .../{cid}/approve from the same person (the dashboard
// confirm page) and is relayed only then. Either way the confirmation expires after two minutes. The daemon
// creates the account only inside that window and reports created or failed.
func (s *Server) postAccountConfirmation(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Account string `json:"account"`
		Pending bool   `json:"pending"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if !accountNamePattern.MatchString(body.Account) {
		s.fail(w, badRequest("account_invalid", "account is not a POSIX account name"))
		return
	}
	ctx := r.Context()
	confirmID := uuid.New()
	expires := s.now().Add(accountConfirmTTL)
	status := "approved"
	if body.Pending {
		status = "pending"
	}
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		grantID, err := s.confirmationAllowed(ctx, q, a, p, body.Account)
		if err != nil {
			return err
		}
		if err := q.InsertAccountConfirmation(ctx, db.InsertAccountConfirmationParams{
			ID: confirmID, MachineID: id, UserID: p.UserID, GrantID: grantID, Account: body.Account, Status: status,
			ExpiresAt: pgtype.Timestamptz{Time: expires, Valid: true},
		}); err != nil {
			return internalErr(err)
		}
		if status == "approved" {
			return s.relayConfirmation(ctx, q, id, confirmID, p.UserID, grantID, body.Account, expires)
		}
		return s.audit(ctx, q, p.UserID, &id, "machine.account_confirmation", confirmID.String(), nil)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id": confirmID.String(), "account": body.Account, "status": status,
		"expiresAt": expires.UTC().Format(time.RFC3339), "online": a.machine.Online,
	})
}

// relayConfirmation appends the account_confirm feed item and audits it.
func (s *Server) relayConfirmation(ctx context.Context, q *db.Queries, machineID, confirmID, userID uuid.UUID, grantID, account string, expires time.Time) error {
	if _, err := store.AppendFeed(ctx, q, "account_confirm", &machineID, map[string]any{
		"confirmationId": confirmID.String(), "userId": userID.String(), "grantId": grantID,
		"account": account, "expiresAt": expires.UTC().Format(time.RFC3339),
	}); err != nil {
		return internalErr(err)
	}
	return s.audit(ctx, q, userID, &machineID, "machine.account_confirmation", confirmID.String(), nil)
}

// approveAccountConfirmation handles POST /machines/{id}/account-confirmations/{cid}/approve. Only the person who
// asked may approve, and only while the confirmation is pending and inside its two minutes. The mapping and the
// policy are checked again first, because they may have changed since the request.
func (s *Server) approveAccountConfirmation(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	cid, err := uuid.Parse(r.PathValue("cid"))
	if err != nil {
		s.fail(w, notFound())
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var expires time.Time
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		row, err := q.GetAccountConfirmation(ctx, db.GetAccountConfirmationParams{MachineID: id, ID: cid})
		if noRows(err) || (err == nil && row.UserID != p.UserID) {
			return notFound()
		}
		if err != nil {
			return internalErr(err)
		}
		grantID, err := s.confirmationAllowed(ctx, q, a, p, row.Account)
		if err != nil {
			return err
		}
		n, err := q.ApproveAccountConfirmation(ctx, db.ApproveAccountConfirmationParams{MachineID: id, ID: cid, UserID: p.UserID})
		if err != nil {
			return internalErr(err)
		}
		if n == 0 {
			if row.Status == "pending" {
				return conflict("confirmation_expired", "this confirmation has expired")
			}
			return conflict("confirmation_not_pending", "this confirmation is no longer waiting for approval")
		}
		expires = row.ExpiresAt.Time
		return s.relayConfirmation(ctx, q, id, cid, p.UserID, grantID, row.Account, expires)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id": cid.String(), "status": "approved", "expiresAt": expires.UTC().Format(time.RFC3339),
		"online": a.machine.Online,
	})
}

// getAccountConfirmation handles GET /machines/{id}/account-confirmations/{cid}. Only the person who asked (or an
// owner or administrator) may read it. Status is pending, approved, created or failed; a pending or approved
// confirmation past its expiry reads as expired. code carries the daemon's stable error code for failed.
func (s *Server) getAccountConfirmation(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	cid, err := uuid.Parse(r.PathValue("cid"))
	if err != nil {
		s.fail(w, notFound())
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	row, err := s.st.Queries().GetAccountConfirmation(r.Context(), db.GetAccountConfirmationParams{MachineID: id, ID: cid})
	if noRows(err) || (err == nil && row.UserID != p.UserID && !a.canManage()) {
		s.fail(w, notFound())
		return
	}
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	status := row.Status
	if (status == "pending" || status == "approved") && !s.now().Before(row.ExpiresAt.Time) {
		status = "expired"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": cid.String(), "account": row.Account, "status": status, "code": textOrNil(row.ResultCode),
		"expiresAt": row.ExpiresAt.Time.UTC().Format(time.RFC3339), "resultAt": timeOrNil(row.ResultAt),
	})
}
