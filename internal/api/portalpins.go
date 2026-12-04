package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// postPortalKeyPin handles POST /machines/{id}/portal-key-pins. The body is a signed
// hsulab.portal-key-pin/1 envelope. It is verified against the machine's current signers, stored as the
// newest pin (an older issuedAt is a rollback, 409 portal_key_pin_rollback) and delivered to the machine
// as a feed item. The relay replays it on every Welcome. Connect never produces the signature.
func (s *Server) postPortalKeyPin(w http.ResponseWriter, r *http.Request, p principal) {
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
	if !a.canManage() {
		s.fail(w, forbidden("not_owner_or_admin"))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	grants, err := q.ListGrantsForMachine(ctx, id)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	state, _, err := s.currentState(ctx, q, a.machine, grants)
	if err != nil {
		s.fail(w, err)
		return
	}
	sessions, err := s.checkSessionSignatures(ctx, q, p, env)
	if err != nil {
		s.fail(w, err)
		return
	}
	pin, err := policy.AcceptPortalKeyPin(env, state, s.policyVerifier(), s.now())
	if err != nil {
		s.fail(w, rejectPolicy(err))
		return
	}
	envRaw, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	issued := pin.IssuedAt.UTC()
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		n, err := q.UpsertPortalKeyPin(ctx, db.UpsertPortalKeyPinParams{
			MachineID: id, IssuedAt: pgtype.Timestamptz{Time: issued, Valid: true}, Document: envRaw, UploadedByUserID: p.UserID,
		})
		if err != nil {
			return internalErr(err)
		}
		if n == 0 {
			return conflict("portal_key_pin_rollback", "a newer Portal key pin is already stored")
		}
		if _, err := store.AppendFeed(ctx, q, "portal_key_pin", &id, map[string]any{"envelope": json.RawMessage(envRaw)}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &id, "machine.portal_key_pin", issued.Format(time.RFC3339), nil); err != nil {
			return err
		}
		// Pinning Portal's SSH keys grants SSH through Portal: high-risk (PROTOCOL.md 12.3.9).
		if err := s.recordSessionSigned(ctx, q, p, sessions, &id, true); err != nil {
			return err
		}
		return s.recordAutomationSigned(ctx, q, env, &id)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"issuedAt": issued.Format(time.RFC3339), "kids": pin.Kids, "online": a.machine.Online,
	})
}
