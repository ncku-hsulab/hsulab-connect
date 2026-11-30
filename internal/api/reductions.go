package api

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Reduction kinds (PROTOCOL.md 12.1a, U1-U4). A reduction only takes access away, so it needs no
// signature. The daemon keeps it as an overlay until a later signed version is accepted.
const (
	reductionDisableSSH        = "disable_ssh"
	reductionDisablePortalCert = "disable_portal_cert"
	reductionRemoveService     = "remove_service"
	reductionUnpublishRoute    = "unpublish_route"
	reductionDisableAdmins     = "disable_admins"
	reductionDisableSharedSrv  = "disable_shared_server"
	reductionRemoveGranteeAcct = "remove_grantee_account"
	reductionTargetMaxChars    = 256
)

// reductionKinds lists the accepted kinds. The target rule says what each kind names.
var reductionKinds = map[string]string{
	reductionDisableSSH:        "",        // no target
	reductionDisablePortalCert: "",        // no target
	reductionRemoveService:     "service", // a service name
	reductionUnpublishRoute:    "service", // the service whose public route is removed
	reductionDisableAdmins:     "",        // no target
	reductionDisableSharedSrv:  "",        // no target
	reductionRemoveGranteeAcct: "grantee", // "<grantee user or role UUID>:<account>"
}

var (
	reductionServicePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	reductionAccountPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// validReductionTarget checks the target for a kind and returns a stable error when it does not fit.
func validReductionTarget(kind, target string) error {
	rule, ok := reductionKinds[kind]
	if !ok {
		return unprocessable("reduction_kind", "unknown reduction kind")
	}
	if len(target) > reductionTargetMaxChars {
		return unprocessable("reduction_target", "target is too long")
	}
	switch rule {
	case "":
		if target != "" {
			return unprocessable("reduction_target", "this kind takes no target")
		}
	case "service":
		if !reductionServicePattern.MatchString(target) {
			return unprocessable("reduction_target", "target must be a service name")
		}
	case "grantee":
		granteeID, account, ok := strings.Cut(target, ":")
		if !ok {
			return unprocessable("reduction_target", "target must be <grantee>:<account>")
		}
		if _, err := uuid.Parse(granteeID); err != nil {
			return unprocessable("reduction_target", "grantee must be a UUID")
		}
		if !reductionAccountPattern.MatchString(account) {
			return unprocessable("reduction_target", "account must be a POSIX account name")
		}
	}
	return nil
}

// createReduction handles POST /machines/{id}/reductions. The owner and any administrator may reduce access. Each reduction is audited, appended to the feed and reflected in
// the owners' AccessViews.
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
	// Owners and administrators may reduce access on any machine, personal or lab (PROTOCOL.md 12.1a).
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
	if err := validReductionTarget(body.Kind, body.Target); err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	reductionID := uuid.New()
	serverTime := s.now().UTC().Truncate(time.Second)
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		seq, err := store.AppendFeed(ctx, q, "reduction", &id, map[string]any{
			"reductionId":   reductionID.String(),
			"reductionKind": body.Kind,
			"target":        body.Target,
			"serverTime":    serverTime.Format(time.RFC3339),
		})
		if err != nil {
			return internalErr(err)
		}
		row, err := q.InsertReduction(ctx, db.InsertReductionParams{
			ID: reductionID, MachineID: id, Kind: body.Kind, Target: body.Target, ActorUserID: p.UserID,
			ServerTime: pgtype.Timestamptz{Time: serverTime, Valid: true}, FeedSeq: seq,
		})
		if err != nil {
			return internalErr(err)
		}
		if err := s.refreshAccessViews(ctx, q, id); err != nil {
			return err
		}
		if err := s.audit(ctx, q, p.UserID, &id, "machine.reduced", body.Kind, map[string]any{"target": body.Target}); err != nil {
			return err
		}
		out = reductionJSON(row, seq)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// reductionJSON is the wire shape of a reduction.
func reductionJSON(row db.MachineReduction, seq int64) map[string]any {
	return map[string]any{
		"id":         row.ID.String(),
		"machineId":  row.MachineID.String(),
		"kind":       row.Kind,
		"target":     row.Target,
		"serverTime": row.ServerTime.Time.UTC().Format(time.RFC3339),
		"seq":        seq,
	}
}

// clearReductions clears the active reductions of a machine that a newly accepted policy version
// supersedes: those whose server time is before the version's issuedAt (PROTOCOL.md 12.1a). Each
// cleared reduction is announced on the feed, so the relay stops replaying it.
func (s *Server) clearReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID, issuedAt time.Time) error {
	cleared, err := q.ClearReductionsSignedBefore(ctx, db.ClearReductionsSignedBeforeParams{
		MachineID: machineID,
		IssuedAt:  pgtype.Timestamptz{Time: issuedAt.UTC(), Valid: true},
	})
	if err != nil {
		return internalErr(err)
	}
	for _, row := range cleared {
		if _, err := store.AppendFeed(ctx, q, "reduction", &machineID, map[string]any{
			"reductionId": row.ID.String(), "cleared": true,
		}); err != nil {
			return internalErr(err)
		}
	}
	return nil
}

// activeReductions returns the reductions of a machine that have not been cleared.
func activeReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID) ([]db.MachineReduction, error) {
	rows, err := q.ListActiveReductionsForMachine(ctx, machineID)
	if err != nil {
		return nil, internalErr(err)
	}
	return rows, nil
}

// foldReductionsIntoPolicy applies active reductions to a draft document, so that signing the draft
// makes them part of the signed policy (12.1a: the draft endpoint folds active reductions in).
func foldReductionsIntoPolicy(doc *policy.MachinePolicy, reds []db.MachineReduction) {
	for _, rd := range reds {
		switch rd.Kind {
		case reductionDisableSSH:
			doc.SSH.Enabled = false
		case reductionDisablePortalCert:
			doc.SSH.PortalCert = false
		case reductionRemoveService:
			kept := doc.Services[:0]
			for _, sv := range doc.Services {
				if sv.Name != rd.Target {
					kept = append(kept, sv)
				}
			}
			doc.Services = kept
		case reductionUnpublishRoute:
			for i := range doc.Services {
				if doc.Services[i].Name == rd.Target {
					doc.Services[i].PublicRoute = false
				}
			}
		case reductionDisableAdmins:
			doc.AdminsAllowed.Tunnel = false
			doc.AdminsAllowed.SSHAccounts = []string{}
		case reductionDisableSharedSrv:
			doc.SSH.SharedServer.Enabled = false
		case reductionRemoveGranteeAcct:
			granteeID, account, ok := strings.Cut(rd.Target, ":")
			if !ok {
				continue
			}
			for i := range doc.SSH.AccountMap {
				if doc.SSH.AccountMap[i].Grantee.ID == granteeID {
					doc.SSH.AccountMap[i].Accounts = withoutString(doc.SSH.AccountMap[i].Accounts, account)
				}
			}
			for i := range doc.Grants {
				if doc.Grants[i].Grantee.ID == granteeID {
					doc.Grants[i].SSHAccounts = withoutString(doc.Grants[i].SSHAccounts, account)
				}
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
