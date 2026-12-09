package api

import (
	"net/http"
	"slices"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// revokeGrant handles POST /machines/{id}/grants/{grantId}/revoke. Owners, administrators and the
// grantee may revoke without a signature: this reduces access. The change is taken at once and
// reported on the feed so that the machine cuts open streams.
func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	gid, err := uuid.Parse(r.PathValue("grantId"))
	if err != nil {
		s.fail(w, notFound())
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	m, err := q.GetMachine(ctx, id)
	if err != nil {
		if noRows(err) {
			s.fail(w, notFound())
			return
		}
		s.fail(w, internalErr(err))
		return
	}
	g, err := q.GetGrant(ctx, gid)
	if err != nil || g.MachineID != id {
		if err != nil && !noRows(err) {
			s.fail(w, internalErr(err))
			return
		}
		s.fail(w, notFound())
		return
	}
	owner := isOwner(m, p.UserID)
	if !owner && !p.Admin && !granteeMatches(p, g) {
		s.fail(w, notFound())
		return
	}
	if g.RevokedAt.Valid {
		s.fail(w, conflict("grant_revoked", "the grant is already revoked"))
		return
	}
	var out db.MachineGrant
	err = s.st.InTx(ctx, func(tx *db.Queries) error {
		revoked, err := tx.RevokeGrant(ctx, db.RevokeGrantParams{
			ID: gid, MachineID: id, RevokedByID: uuid.NullUUID{UUID: p.UserID, Valid: true},
		})
		if err != nil {
			if noRows(err) {
				return conflict("grant_revoked", "the grant is already revoked")
			}
			return internalErr(err)
		}
		out = revoked
		if _, err := accesschange.Record(ctx, tx, accesschange.Change{
			Kind: accesschange.KindGrantRevoked, MachineID: id, GrantID: gid, Actor: p.UserID, ServerTime: s.now(),
		}); err != nil {
			return internalErr(err)
		}
		// A grantee who loses an SSH grant loses that machine's SSH: their browser terminals on it end (PROTOCOL.md 12.8).
		if g.GranteeUserID.Valid && slices.Contains(g.Permissions, permSSH) {
			mid := id
			if _, err := sessionkeys.RevokeTerminalsForRights(ctx, tx, g.GranteeUserID.UUID, &mid); err != nil {
				return internalErr(err)
			}
		}
		if err := s.refreshAccessViews(ctx, tx, id); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, p.UserID, &id, "grant.revoked", gid.String(), map[string]any{"owner": owner, "admin": p.Admin}); err != nil {
			return err
		}
		if g.GranteeUserID.Valid && g.GranteeUserID.UUID != p.UserID {
			data := map[string]any{"machineId": id.String(), "grantId": gid.String(), "by": "revoke"}
			if name := notifybridge.MachineName(ctx, tx, id); name != "" {
				data["machineName"] = name
			}
			return notifybridge.Enqueue(ctx, tx, notifybridge.Event{
				ID:        notifybridge.TopicGrantEnded + ":" + gid.String() + ":" + g.GranteeUserID.UUID.String(),
				Topic:     notifybridge.TopicGrantEnded,
				Recipient: g.GranteeUserID.UUID.String(),
				Data:      data,
			})
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grantJSON(out))
}
