package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// createReduction handles POST /machines/{id}/reductions. The owner and any administrator may reduce access on any
// machine, personal or lab (PROTOCOL.md 12.1a). The reduction is one access change (PROTOCOL.md 12.15): it is audited,
// fed, and reflected in the owners' AccessViews, in one transaction.
func (s *Server) createReduction(w http.ResponseWriter, r *http.Request, p principal) {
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
	var body struct {
		Kind   string `json:"kind"`
		Target string `json:"target"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if code, msg := accesschange.CheckReduction(body.Kind, body.Target); code != "" {
		s.fail(w, unprocessable(code, msg))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		// Ordered against policy acceptance on the same machine (clearReductions).
		if _, err := q.LockMachine(ctx, id); err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		rec, err := accesschange.Record(ctx, q, accesschange.Change{
			Kind: body.Kind, MachineID: id, Target: body.Target, Actor: p.UserID, ServerTime: s.now(),
		})
		if err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &id, "machine.reduced", body.Kind, map[string]any{"target": body.Target}); err != nil {
			return err
		}
		out = reductionJSON(rec.ID, rec.Change, rec.Seq)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// reductionJSON is the wire shape of a reduction.
func reductionJSON(id uuid.UUID, c accesschange.Change, seq int64) map[string]any {
	return map[string]any{
		"id":         id.String(),
		"machineId":  c.MachineID.String(),
		"kind":       c.Kind,
		"target":     c.Target,
		"serverTime": c.ServerTime.Format(time.RFC3339),
		"seq":        seq,
	}
}

// clearReductions clears the policy reductions of a machine that a newly accepted policy version supersedes: those
// accepted before it, by feed order (PROTOCOL.md 12.20). The machine row is locked by the version's compare-and-set,
// and createReduction takes the same lock, so feed order is acceptance order.
func (s *Server) clearReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID, policySeq int64) error {
	if err := accesschange.ClearPolicyReductions(ctx, q, machineID, policySeq); err != nil {
		return internalErr(err)
	}
	return nil
}

// activeReductions returns the policy reductions of a machine that have not been cleared.
func activeReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID) ([]db.AccessChange, error) {
	rows, err := q.ListActiveReductionsForMachine(ctx, machineID)
	if err != nil {
		return nil, internalErr(err)
	}
	return rows, nil
}

// foldReductions applies the active reductions of a machine to a draft of its policy, so that signing the draft makes them
// part of the signed policy (12.1a: the draft endpoint folds active reductions in). It returns them.
func foldReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID, doc *policy.MachinePolicy) ([]db.AccessChange, error) {
	reds, err := activeReductions(ctx, q, machineID)
	if err != nil {
		return nil, err
	}
	usernames := map[string]string{}
	for id := range removedAccountsOf(reds) {
		uid, err := uuid.Parse(id)
		if err != nil {
			continue
		}
		// A role has no row here, and no account of its own.
		du, err := q.GetDirectoryUser(ctx, uid)
		if err != nil && !noRows(err) {
			return nil, internalErr(err)
		}
		usernames[id] = du.Username
	}
	foldReductionsIntoPolicy(doc, reds, usernames)
	return reds, nil
}

// foldReductionsIntoPolicy is foldReductions without the reads. usernames are the directory usernames of the people whose
// accounts were removed.
func foldReductionsIntoPolicy(doc *policy.MachinePolicy, reds []db.AccessChange, usernames map[string]string) {
	for _, rd := range reds {
		switch rd.Kind {
		case accesschange.KindDisableSSH:
			doc.SSH.Enabled = false
		case accesschange.KindDisablePortalCert:
			doc.SSH.PortalCert = false
		case accesschange.KindRemoveService:
			kept := doc.Services[:0]
			for _, sv := range doc.Services {
				if sv.Name != rd.Target {
					kept = append(kept, sv)
				}
			}
			doc.Services = kept
		case accesschange.KindUnpublishRoute:
			for i := range doc.Services {
				if doc.Services[i].Name == rd.Target {
					doc.Services[i].PublicRoute = false
				}
			}
		case accesschange.KindDisableAdmins:
			doc.AdminsAllowed.Tunnel = false
			doc.AdminsAllowed.SSHAccounts = []string{}
		case accesschange.KindDisableSharedServer:
			doc.SSH.SharedServer.Enabled = false
		case accesschange.KindRemoveGranteeAccount:
			if granteeID, account, ok := accesschange.GranteeOf(rd.Target); ok {
				removeAccount(doc, granteeID, account, usernames[granteeID])
			}
		}
	}
}

// withoutString returns list without every occurrence of s. The input is not modified.
func withoutString(list []string, s string) []string {
	out := make([]string, 0, len(list))
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
