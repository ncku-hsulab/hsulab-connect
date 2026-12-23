package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Change of authority: the handover API (PROTOCOL.md 12.1b). Connect stores the offer, checks the target's acceptance
// and the chain state, and gives the final version to the current signers. It never signs a version, so the machine
// still decides: the signer's envelope goes through the same policy path as every other version (acceptPolicy).
//
// Flow. A current signer proposes (POST). A user target then accepts with its own chain (POST accept), or declines
// (POST decline); the proposer is told. Once the change is ready to sign (a lab target at once, a user target after
// acceptance), a current signer fetches the final document, signs it, and submits it (POST submit). The version
// carries the acceptance, so only a signer can make it a version. Any party may end an open change: the proposer or
// a current signer cancels it (POST cancel).

// Change states as stored (migration 00028).
const (
	authorityPendingAcceptance = "PENDING_ACCEPTANCE"
	authorityPendingSignature  = "PENDING_SIGNATURE"
	authorityApplied           = "APPLIED"
	authorityDeclined          = "DECLINED"
	authorityCancelled         = "CANCELED"
	// Targets and previousOwner values.
	authorityTargetUser = "user"
	authorityTargetLab  = "lab"
	previousOwnerKeep   = "keep"
	previousOwnerRemove = "remove"
)

// authorityTargetJSON names the new authority. A user target is given by userId, or by username when it is unambiguous.
type authorityTargetJSON struct {
	Type     string `json:"type"`
	UserID   string `json:"userId,omitempty"`
	Username string `json:"username,omitempty"`
}

// proposeAuthorityBody is the POST body of a proposal.
type proposeAuthorityBody struct {
	Target        authorityTargetJSON `json:"target"`
	PreviousOwner string              `json:"previousOwner"`
}

// authorityIDs reads the machine and change IDs of a change route.
func authorityIDs(r *http.Request) (uuid.UUID, uuid.UUID, error) {
	mid, err := pathUUID(r)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	cid, err := uuid.Parse(r.PathValue("cid"))
	if err != nil {
		return uuid.Nil, uuid.Nil, notFound()
	}
	return mid, cid, nil
}

// loadChange reads a change and checks that it belongs to the machine. Other IDs are reported as not found.
func loadChange(ctx context.Context, q *db.Queries, machineID, changeID uuid.UUID) (db.MachineAuthorityChange, error) {
	row, err := q.GetAuthorityChange(ctx, changeID)
	if err != nil {
		if noRows(err) {
			return db.MachineAuthorityChange{}, notFound()
		}
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	if row.MachineID != machineID {
		return db.MachineAuthorityChange{}, notFound()
	}
	return row, nil
}

// isOpenChange is true while a change can still be accepted, signed or canceled.
func isOpenChange(row db.MachineAuthorityChange) bool {
	return row.Status == authorityPendingAcceptance || row.Status == authorityPendingSignature
}

// isTarget reports whether the caller is the user the change offers the machine to.
func isTarget(row db.MachineAuthorityChange, user uuid.UUID) bool {
	return row.TargetUserID.Valid && row.TargetUserID.UUID == user
}

// authorityTargetOf is the target as the API names it.
func authorityTargetOf(row db.MachineAuthorityChange) map[string]any {
	if row.TargetKind == authorityTargetLab {
		return map[string]any{"type": authorityTargetLab}
	}
	return map[string]any{"type": authorityTargetUser, "userId": row.TargetUserID.UUID.String()}
}

// authorityView is the wire shape of a change (openapi AuthorityChange). The payload is the document the step works on:
// the offer before acceptance, the final version (with the acceptance) once the change is ready to sign. It is left out
// of summaries. stale is true when the machine's head moved after the offer was made, so the change can no longer apply.
func (s *Server) authorityView(ctx context.Context, q *db.Queries, row db.MachineAuthorityChange, m db.Machine, withPayload bool) (map[string]any, error) {
	doc, err := policy.MachinePolicyOf(row.Offer)
	if err != nil {
		return nil, internalErr(err)
	}
	proposer := row.ProposerUserID
	proposerName, proposerUsername := directoryNames(ctx, q, proposer)
	out := map[string]any{
		"id":            row.ID.String(),
		"machineId":     row.MachineID.String(),
		"status":        row.Status,
		"previousOwner": row.PreviousOwner,
		"target":        authorityTargetOf(row),
		"proposedBy": map[string]any{
			"userId": proposer.String(), "name": proposerName, "username": proposerUsername,
		},
		"version":        row.PrevVersion + 1,
		"prevHash":       row.PrevHash,
		"offerHash":      row.OfferHash,
		"signers":        doc.Signers,
		"createdAt":      row.CreatedAt.Time.UTC().Format(time.RFC3339),
		"updatedAt":      row.UpdatedAt.Time.UTC().Format(time.RFC3339),
		"decidedAt":      nil,
		"appliedVersion": nil,
		"stale":          isOpenChange(row) && (row.PrevHash != m.PolicyHeadHash.String || row.PrevVersion != m.PolicyVersion),
		"payload":        nil,
	}
	if row.DecidedAt.Valid {
		out["decidedAt"] = row.DecidedAt.Time.UTC().Format(time.RFC3339)
	}
	if row.AppliedVersion.Valid {
		out["appliedVersion"] = row.AppliedVersion.Int64
	}
	if withPayload {
		raw := row.Offer
		if len(row.FinalDoc) > 0 {
			raw = row.FinalDoc
		}
		out["payload"] = policy.EncodeBase64URL(raw)
		out["challenge"] = policy.HashBase64URL(raw)
	}
	return out, nil
}

// proposeAuthorityChange handles POST /machines/{id}/authority-changes. Only a current signer proposes: the owner of a
// personal machine, or an administrator of a lab machine. The offer is the next version with the new authority, the new
// signer set and the old owner's grant under previousOwner. Nothing changes on the machine until the change is applied.
func (s *Server) proposeAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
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
	if !a.canApproveRequests() {
		s.fail(w, forbidden("not_a_signer"))
		return
	}
	var body proposeAuthorityBody
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.PreviousOwner != previousOwnerKeep && body.PreviousOwner != previousOwnerRemove {
		s.fail(w, unprocessable("previous_owner", "previousOwner is keep or remove"))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		row, err := s.proposeInTx(ctx, q, p, id, body)
		if err != nil {
			return err
		}
		m, err := q.GetMachine(ctx, id)
		if err != nil {
			return internalErr(err)
		}
		out, err = s.authorityView(ctx, q, row, m, true)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// proposeInTx builds the offer, stores it and queues the notice. An open change blocks a new one, unless it is
// stale (the head moved after it was made): then it is canceled, so the machine can be offered again.
func (s *Server) proposeInTx(ctx context.Context, q *db.Queries, p principal, machineID uuid.UUID, body proposeAuthorityBody) (db.MachineAuthorityChange, error) {
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	open, err := q.GetOpenAuthorityChangeForMachine(ctx, machineID)
	switch {
	case err == nil && open.PrevHash == m.PolicyHeadHash.String && open.PrevVersion == m.PolicyVersion:
		return db.MachineAuthorityChange{}, conflict("authority_change_pending", "a change of authority is already open for this machine")
	case err == nil:
		if _, err := q.EndAuthorityChange(ctx, db.EndAuthorityChangeParams{
			Status: authorityCancelled, DecidedByUserID: uuid.NullUUID{UUID: p.UserID, Valid: true}, ID: open.ID,
		}); err != nil {
			return db.MachineAuthorityChange{}, internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &machineID, "machine.authority_canceled", open.ID.String(), map[string]any{"reason": "stale"}); err != nil {
			return db.MachineAuthorityChange{}, err
		}
	case !noRows(err):
		return db.MachineAuthorityChange{}, internalErr(err)
	}

	grants, err := q.ListGrantsForMachine(ctx, machineID)
	if err != nil {
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	current := access{caller: p, machine: m, owner: isOwner(m, p.UserID), admin: p.Admin, grants: grants}
	doc, err := s.draftFromState(ctx, q, current)
	if err != nil {
		return db.MachineAuthorityChange{}, err
	}
	target, signers, err := s.handoverTarget(ctx, q, p, m, body.Target)
	if err != nil {
		return db.MachineAuthorityChange{}, err
	}
	doc.Kind = target.kind
	doc.OwnerUserID = target.owner.String()
	doc.Signers = signers
	doc.AuthorityChange = &policy.AuthorityChange{To: policy.Authority{Type: target.authorityType, UserID: target.owner.String()}}
	if err := s.applyPreviousOwner(ctx, q, machineID, &doc, m.OwnerUserID, body.PreviousOwner, grants); err != nil {
		return db.MachineAuthorityChange{}, err
	}
	if err := doc.Validate(); err != nil {
		return db.MachineAuthorityChange{}, rejectPolicy(err)
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	offerHash, err := policy.OfferHash(doc)
	if err != nil {
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	status := authorityPendingAcceptance
	var final []byte
	if target.kind == kindLab {
		// A lab needs no acceptance: the offer is the final document.
		status = authorityPendingSignature
		final = raw
	}
	arg := db.InsertAuthorityChangeParams{
		MachineID: machineID, ProposerUserID: p.UserID, TargetKind: target.targetKind,
		PreviousOwner: body.PreviousOwner, Status: status, PrevVersion: int64(doc.Version - 1), //nolint:gosec // versions are small counters
		PrevHash: doc.PrevHash, Offer: raw, OfferHash: offerHash, FinalDoc: final,
	}
	if target.targetKind == authorityTargetUser {
		arg.TargetUserID = uuid.NullUUID{UUID: target.owner, Valid: true}
	}
	row, err := q.InsertAuthorityChange(ctx, arg)
	if err != nil {
		return db.MachineAuthorityChange{}, internalErr(err)
	}
	if err := s.audit(ctx, q, p.UserID, &machineID, "machine.authority_proposed", row.ID.String(), map[string]any{
		"changeId": row.ID.String(), "targetKind": target.targetKind, "previousOwner": body.PreviousOwner,
		"fromKind": m.Kind, "toKind": target.kind, "version": doc.Version,
	}); err != nil {
		return db.MachineAuthorityChange{}, err
	}
	if target.targetKind == authorityTargetUser {
		if err := s.notifyAuthorityOffered(ctx, q, m, row); err != nil {
			return db.MachineAuthorityChange{}, err
		}
	}
	return row, nil
}

// handoverTarget is the new authority of a proposal: its kind, owner, the authority type, and the pinned signer set.
type handoverTarget struct {
	kind          string
	targetKind    string
	authorityType string
	owner         uuid.UUID
}

// handoverTarget resolves a target. A lab target is the current administrator chains (the same set a lab genesis pins),
// and the proposer becomes its recorded administrator, so the proposer must be one. A user target is that user's own
// chain alone, and the user must be active with a chain.
func (s *Server) handoverTarget(ctx context.Context, q *db.Queries, p principal, m db.Machine, t authorityTargetJSON) (handoverTarget, []policy.SignerChain, error) {
	switch t.Type {
	case authorityTargetLab:
		if !p.Admin {
			return handoverTarget{}, nil, forbidden("lab_requires_admin")
		}
		if m.Kind == kindLab {
			return handoverTarget{}, nil, unprocessable("authority_unchanged", "the machine is already a lab machine")
		}
		pins, _, err := s.adminSignerChains(ctx, q)
		if err != nil {
			return handoverTarget{}, nil, err
		}
		if !slices.ContainsFunc(pins, func(sc policy.SignerChain) bool { return sc.UserID == p.UserID.String() }) {
			return handoverTarget{}, nil, unprocessable("lab_owner_not_admin", "the proposer must be an administrator with a device chain")
		}
		return handoverTarget{kind: kindLab, targetKind: authorityTargetLab, authorityType: authorityTargetLab, owner: p.UserID}, pins, nil
	case authorityTargetUser:
		uid, err := s.resolveTargetUser(ctx, q, t)
		if err != nil {
			return handoverTarget{}, nil, err
		}
		du, err := q.GetDirectoryUser(ctx, uid)
		if err != nil {
			if noRows(err) {
				return handoverTarget{}, nil, unprocessable("target_unknown", "the new owner is not in the directory")
			}
			return handoverTarget{}, nil, internalErr(err)
		}
		if du.Status != statusActive {
			return handoverTarget{}, nil, unprocessable("target_inactive", "the new owner is not active")
		}
		if m.Kind == kindPersonal && uid == m.OwnerUserID {
			return handoverTarget{}, nil, unprocessable("authority_unchanged", "the machine already belongs to this user")
		}
		rows, err := q.ListDeviceKeysForUser(ctx, uid)
		if err != nil {
			return handoverTarget{}, nil, internalErr(err)
		}
		root, ok := chainRootKeyID(rows)
		if !ok {
			return handoverTarget{}, nil, unprocessable("target_no_chain", "the new owner has no device chain")
		}
		return handoverTarget{kind: kindPersonal, targetKind: authorityTargetUser, authorityType: authorityTargetUser, owner: uid},
			[]policy.SignerChain{{UserID: uid.String(), RootKeyID: root}}, nil
	default:
		return handoverTarget{}, nil, unprocessable("target_type", "target.type is user or lab")
	}
}

// resolveTargetUser returns the user a target names. A username must match exactly one directory user.
func (s *Server) resolveTargetUser(ctx context.Context, q *db.Queries, t authorityTargetJSON) (uuid.UUID, error) {
	if t.UserID != "" {
		uid, err := uuid.Parse(t.UserID)
		if err != nil {
			return uuid.Nil, unprocessable("target_unknown", "target.userId must be a UUID")
		}
		return uid, nil
	}
	name := strings.TrimSpace(t.Username)
	if name == "" {
		return uuid.Nil, unprocessable("target_unknown", "a user target needs userId or username")
	}
	rows, err := q.ListDirectoryUsersByUsername(ctx, name)
	if err != nil {
		return uuid.Nil, internalErr(err)
	}
	switch len(rows) {
	case 0:
		return uuid.Nil, unprocessable("target_unknown", "no directory user has that username")
	case 1:
		return rows[0].ID, nil
	default:
		return uuid.Nil, unprocessable("target_ambiguous", "more than one directory user has that username; name the userId")
	}
}

// applyPreviousOwner sets what the old owner keeps. remove drops every grant and account entry of the old owner from the
// document, so the mirror revokes them when the version is applied (the existing path). keep makes the old owner a normal
// grantee with the SSH accounts they hold now as owner, with VIEW and FORWARD; SSH only when they have an account.
func (s *Server) applyPreviousOwner(ctx context.Context, q *db.Queries, machineID uuid.UUID, doc *policy.MachinePolicy, oldOwner uuid.UUID, mode string, grants []db.MachineGrant) error {
	id := oldOwner.String()
	if mode == previousOwnerRemove {
		doc.Grants = slices.DeleteFunc(doc.Grants, func(g policy.Grant) bool { return g.Grantee.Type == "user" && g.Grantee.ID == id })
		doc.SSH.AccountMap = slices.DeleteFunc(doc.SSH.AccountMap, func(e policy.AccountMap) bool { return e.Grantee.Type == "user" && e.Grantee.ID == id })
		return nil
	}
	if slices.ContainsFunc(doc.Grants, func(g policy.Grant) bool { return g.Grantee.Type == "user" && g.Grantee.ID == id }) {
		return nil
	}
	du, err := q.GetDirectoryUser(ctx, oldOwner)
	if err != nil {
		if noRows(err) {
			return unprocessable("target_unknown", "the current owner is not in the directory")
		}
		return internalErr(err)
	}
	rows, err := q.ListDeviceKeysForUser(ctx, oldOwner)
	if err != nil {
		return internalErr(err)
	}
	root, ok := chainRootKeyID(rows)
	if !ok {
		return unprocessable("previous_owner_no_chain", "the current owner has no device chain to keep a grant on")
	}
	removed, err := activeRemovedAccounts(ctx, q, machineID)
	if err != nil {
		return err
	}
	accounts := removed.left(id, principalsFor(principal{UserID: oldOwner, Username: du.Username}, *doc, grants, true, s.now()).Accounts)
	perms := []string{permVIEW, permFORWARD}
	sshAccounts := []string{}
	if len(accounts) > 0 {
		perms = append(perms, permSSH)
		sshAccounts = accounts
	}
	doc.Grants = append(doc.Grants, policy.Grant{
		ID:          uuid.NewString(),
		Grantee:     policy.Grantee{Type: "user", ID: id, ChainRootKeyID: root},
		Permissions: perms,
		SSHAccounts: sshAccounts,
	})
	return nil
}

// draftFromState is the next version of the machine's chain with the active reductions folded in, as policyDraft
// returns it, before any change of authority is made to it.
func (s *Server) draftFromState(ctx context.Context, q *db.Queries, a access) (policy.MachinePolicy, error) {
	st, doc, err := s.currentState(ctx, q, a.machine, a.grants)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	reds, err := foldReductions(ctx, q, a.machine.ID, &doc)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	dropEndedGrants(&doc, st.Revoked, a.grants, s.now())
	issued := s.now().UTC().Truncate(time.Second)
	for _, rd := range reds {
		// The next version must be issued after every active reduction, or accepting it would not clear them (PROTOCOL.md 12.1a).
		if !issued.After(rd.ServerTime.Time) {
			issued = rd.ServerTime.Time.Add(time.Second)
		}
	}
	doc.Version = st.Version + 1
	doc.PrevHash = st.HeadHash
	doc.IssuedAt = policy.NewTimestamp(issued)
	return doc, nil
}

// dropEndedGrants leaves revoked and expired grants out of a draft. They give nothing, and a version that carries one is
// refused as a whole (Q6: grant_resurrected, grant_expired).
func dropEndedGrants(doc *policy.MachinePolicy, ended map[string]struct{}, held []db.MachineGrant, now time.Time) {
	doc.Grants = slices.DeleteFunc(doc.Grants, func(g policy.Grant) bool {
		if _, bad := ended[g.ID]; bad {
			return true
		}
		return slices.ContainsFunc(held, func(h db.MachineGrant) bool { return h.ID.String() == g.ID && !grantActive(h, now) })
	})
}

// listAuthorityChanges handles GET /machines/{id}/authority-changes for the current signers: recent changes of the machine.
func (s *Server) listAuthorityChanges(w http.ResponseWriter, r *http.Request, p principal) {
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
	if !a.canApproveRequests() {
		s.fail(w, forbidden("not_a_signer"))
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListAuthorityChangesForMachine(ctx, id)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item, err := s.authorityView(ctx, q, row, a.machine, false)
		if err != nil {
			s.fail(w, err)
			return
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// getAuthorityChange handles GET /machines/{id}/authority-changes/{cid}. The current signers and the target see it.
func (s *Server) getAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
	mid, cid, err := authorityIDs(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	row, err := loadChange(ctx, q, mid, cid)
	if err != nil {
		s.fail(w, err)
		return
	}
	m, err := q.GetMachine(ctx, mid)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	if !isTarget(row, p.UserID) {
		a, err := s.loadAccess(ctx, p, mid, false)
		if err != nil || !a.canApproveRequests() {
			s.fail(w, notFound())
			return
		}
	}
	out, err := s.authorityView(ctx, q, row, m, true)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// listMyAuthorityOffers handles GET /me/authority-changes: the machines offered to the caller, waiting for their acceptance.
func (s *Server) listMyAuthorityOffers(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListAuthorityOffersForUser(ctx, uuid.NullUUID{UUID: p.UserID, Valid: true})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		m, err := q.GetMachine(ctx, row.MachineID)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		item, err := s.authorityView(ctx, q, row, m, true)
		if err != nil {
			s.fail(w, err)
			return
		}
		item["machineName"] = m.Name
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// acceptAuthorityChange handles POST /machines/{id}/authority-changes/{cid}/accept. The target sends the acceptance
// envelope it signed with its own chain. Connect checks it against the offer (version, prevHash, offer hash, owner) and
// the target's pinned chain, then stores it. The change is now ready to sign: the final version carries the acceptance and
// a current signer signs it (POST submit). The machine does not change here.
func (s *Server) acceptAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
	mid, cid, err := authorityIDs(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	env, err := readEnvelope(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		row, err := loadChange(ctx, q, mid, cid)
		if err != nil {
			return err
		}
		if !isTarget(row, p.UserID) {
			return notFound()
		}
		if row.Status != authorityPendingAcceptance {
			return conflict("authority_change_state", "the change is not waiting for acceptance")
		}
		m, err := q.GetMachine(ctx, mid)
		if err != nil {
			return internalErr(err)
		}
		if err := checkAuthorityFresh(row, m); err != nil {
			return err
		}
		final, err := s.verifyAcceptance(ctx, q, p, row, env)
		if err != nil {
			return err
		}
		canon, err := env.Canonical()
		if err != nil {
			return internalErr(err)
		}
		n, err := q.SetAuthorityChangeAccepted(ctx, db.SetAuthorityChangeAcceptedParams{ID: cid, Acceptance: canon, FinalDoc: final})
		if err != nil {
			return internalErr(err)
		}
		if n == 0 {
			return conflict("authority_change_state", "the change is no longer waiting for acceptance")
		}
		if err := s.audit(ctx, q, p.UserID, &mid, "machine.authority_accepted", cid.String(), map[string]any{"changeId": cid.String()}); err != nil {
			return err
		}
		updated, err := q.GetAuthorityChange(ctx, cid)
		if err != nil {
			return internalErr(err)
		}
		if err := s.notifyAuthorityDecided(ctx, q, m, updated, "ACCEPTED"); err != nil {
			return err
		}
		out, err = s.authorityView(ctx, q, updated, m, true)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// checkAuthorityFresh refuses a change made against a head the machine no longer has. The proposer must propose again.
func checkAuthorityFresh(row db.MachineAuthorityChange, m db.Machine) error {
	if row.PrevHash != m.PolicyHeadHash.String || row.PrevVersion != m.PolicyVersion {
		return conflict("authority_change_stale", "the machine's policy moved after this change was offered; propose it again")
	}
	return nil
}

// verifyAcceptance checks the target's acceptance and returns the final document (the offer with the acceptance inside).
// The acceptance must come from the target's own chain (pinned, not revoked), name this offer exactly, and name the target.
func (s *Server) verifyAcceptance(ctx context.Context, q *db.Queries, p principal, row db.MachineAuthorityChange, env policy.Envelope) ([]byte, error) {
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		return nil, internalErr(err)
	}
	root, ok := chainRootKeyID(rows)
	if !ok {
		return nil, unprocessable("target_no_chain", "the target has no device chain")
	}
	pins := []policy.SignerChain{{UserID: p.UserID.String(), RootKeyID: root}}
	revoked, err := revokedSignerKeys(ctx, q, pins)
	if err != nil {
		return nil, err
	}
	payload, err := s.policyVerifier().VerifySigners(env, pins, revoked)
	if err != nil {
		return nil, unprocessable(acceptanceCode(err), "the acceptance is not signed by the target's chain: "+err.Error())
	}
	var acc policy.AuthorityAccept
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&acc); err != nil {
		return nil, unprocessable("authority_not_accepted", "the acceptance is not a valid authority acceptance")
	}
	if acc.Type != policy.TypeAuthorityAccept || acc.MachineID != row.MachineID.String() || acc.Version != uint64(row.PrevVersion+1) || //nolint:gosec // versions are small counters
		acc.PrevHash != row.PrevHash || acc.OfferHash != row.OfferHash || acc.OwnerUserID != p.UserID.String() || acc.AcceptedAt.IsZero() {
		return nil, unprocessable("authority_not_accepted", "the acceptance does not match this offer")
	}
	doc, err := policy.MachinePolicyOf(row.Offer)
	if err != nil {
		return nil, internalErr(err)
	}
	doc.AuthorityChange.Acceptance = &env
	if err := doc.Validate(); err != nil {
		return nil, rejectPolicy(err)
	}
	final, err := jcs.Marshal(doc)
	if err != nil {
		return nil, internalErr(err)
	}
	return final, nil
}

// acceptanceCode is the stable error code of a failed acceptance check: the protocol's code when it names one.
func acceptanceCode(err error) string {
	if code := policy.CodeOf(err); code != "" {
		return code
	}
	return "authority_not_accepted"
}

// declineAuthorityChange handles POST /machines/{id}/authority-changes/{cid}/decline. Only the target declines.
func (s *Server) declineAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
	s.endAuthorityByTarget(w, r, p, authorityDeclined, "machine.authority_declined")
}

// endAuthorityByTarget ends a change that waits for the target's acceptance. The proposer is told the outcome, which is
// the change's final status.
func (s *Server) endAuthorityByTarget(w http.ResponseWriter, r *http.Request, p principal, status, action string) {
	mid, cid, err := authorityIDs(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		row, err := loadChange(ctx, q, mid, cid)
		if err != nil {
			return err
		}
		if !isTarget(row, p.UserID) {
			return notFound()
		}
		if row.Status != authorityPendingAcceptance {
			return conflict("authority_change_state", "the change is not waiting for acceptance")
		}
		if err := s.endChange(ctx, q, p, row, status, action); err != nil {
			return err
		}
		m, err := q.GetMachine(ctx, mid)
		if err != nil {
			return internalErr(err)
		}
		updated, err := q.GetAuthorityChange(ctx, cid)
		if err != nil {
			return internalErr(err)
		}
		if err := s.notifyAuthorityDecided(ctx, q, m, updated, status); err != nil {
			return err
		}
		out, err = s.authorityView(ctx, q, updated, m, false)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// cancelAuthorityChange handles POST /machines/{id}/authority-changes/{cid}/cancel. The proposer or a current signer may
// cancel an open change. Nothing changes on the machine.
func (s *Server) cancelAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
	mid, cid, err := authorityIDs(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	row, err := loadChange(ctx, q, mid, cid)
	if err != nil {
		s.fail(w, err)
		return
	}
	if row.ProposerUserID != p.UserID {
		a, err := s.loadAccess(ctx, p, mid, false)
		if err != nil || !a.canApproveRequests() {
			s.fail(w, forbidden("not_a_signer"))
			return
		}
	}
	var out map[string]any
	err = s.st.InTx(ctx, func(tq *db.Queries) error {
		row, err := loadChange(ctx, tq, mid, cid)
		if err != nil {
			return err
		}
		if !isOpenChange(row) {
			return conflict("authority_change_state", "the change is already finished")
		}
		if err := s.endChange(ctx, tq, p, row, authorityCancelled, "machine.authority_canceled"); err != nil {
			return err
		}
		m, err := tq.GetMachine(ctx, mid)
		if err != nil {
			return internalErr(err)
		}
		updated, err := tq.GetAuthorityChange(ctx, cid)
		if err != nil {
			return internalErr(err)
		}
		out, err = s.authorityView(ctx, tq, updated, m, false)
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// endChange moves an open change to a final state and audits it.
func (s *Server) endChange(ctx context.Context, q *db.Queries, p principal, row db.MachineAuthorityChange, status, action string) error {
	n, err := q.EndAuthorityChange(ctx, db.EndAuthorityChangeParams{
		Status: status, DecidedByUserID: uuid.NullUUID{UUID: p.UserID, Valid: true}, ID: row.ID,
	})
	if err != nil {
		return internalErr(err)
	}
	if n == 0 {
		return conflict("authority_change_state", "the change is already finished")
	}
	return s.audit(ctx, q, p.UserID, &row.MachineID, action, row.ID.String(), map[string]any{"changeId": row.ID.String(), "status": status})
}

// submitAuthorityChange handles POST /machines/{id}/authority-changes/{cid}/submit. A current signer submits the signed
// final document. It must be the document this change holds, byte for byte, so the signer cannot change the offer after
// the target accepted it. The version then goes through the ordinary policy path (acceptPolicy), which checks the
// signatures, the acceptance and the head, and retires this change as applied.
func (s *Server) submitAuthorityChange(w http.ResponseWriter, r *http.Request, p principal) {
	mid, cid, err := authorityIDs(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, mid, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canApproveRequests() {
		s.fail(w, forbidden("not_a_signer"))
		return
	}
	env, err := readEnvelope(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var doc policy.MachinePolicy
	var next uint64
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		row, err := loadChange(ctx, q, mid, cid)
		if err != nil {
			return err
		}
		if row.Status != authorityPendingSignature {
			return conflict("authority_change_state", "the change is not ready to sign")
		}
		m, err := q.GetMachine(ctx, mid)
		if err != nil {
			return internalErr(err)
		}
		if err := checkAuthorityFresh(row, m); err != nil {
			return err
		}
		payload, err := policy.DecodeBase64URL(env.Payload)
		if err != nil || !slices.Equal(payload, row.FinalDoc) {
			return unprocessable("authority_change_mismatch", "the signed document is not the document of this change")
		}
		doc, err = s.acceptPolicy(ctx, q, p, mid, env, nil)
		if err != nil {
			return err
		}
		next = doc.Version
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"machineId": mid.String(), "version": next, "headHash": policy.HashBase64URL(mustPayload(env)), "status": authorityApplied,
	})
}

// notifyAuthorityOffered tells the target that a machine is offered to them. The event ID is the change's.
func (s *Server) notifyAuthorityOffered(ctx context.Context, q *db.Queries, m db.Machine, row db.MachineAuthorityChange) error {
	if !s.cfg.AuthorityNotify || !row.TargetUserID.Valid {
		return nil
	}
	return notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicAuthorityOffered + ":" + row.ID.String(),
		Topic:     notifybridge.TopicAuthorityOffered,
		Recipient: row.TargetUserID.UUID.String(),
		Data: map[string]any{
			"changeId": row.ID.String(), "machineId": m.ID.String(), "machineName": m.Name,
			"proposerUserId": row.ProposerUserID.String(), "previousOwner": row.PreviousOwner,
		},
	})
}

// notifyAuthorityDecided tells the proposer how the target answered (ACCEPTED or DECLINED).
func (s *Server) notifyAuthorityDecided(ctx context.Context, q *db.Queries, m db.Machine, row db.MachineAuthorityChange, status string) error {
	if !s.cfg.AuthorityNotify {
		return nil
	}
	return notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicAuthorityDecided + ":" + row.ID.String() + ":" + status,
		Topic:     notifybridge.TopicAuthorityDecided,
		Recipient: row.ProposerUserID.String(),
		Data: map[string]any{
			"changeId": row.ID.String(), "machineId": m.ID.String(), "machineName": m.Name,
			"status": status, "targetUserId": row.TargetUserID.UUID.String(),
		},
	})
}

// notifyMachineBecameLab tells every current administrator that a machine is now a lab machine. It runs when an accepted
// version moves a machine's authority to the lab, whether it came through the handover or a local reset.
func (s *Server) notifyMachineBecameLab(ctx context.Context, q *db.Queries, machineID uuid.UUID, name string, version uint64) error {
	if !s.cfg.AuthorityNotify {
		return nil
	}
	pins, err := s.trustedPins(ctx, q)
	if err != nil {
		return internalErr(err)
	}
	for _, sg := range pins {
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
			ID:        fmt.Sprintf("%s:%s:%d:%s", notifybridge.TopicMachineBecameLab, machineID, version, sg.UserID),
			Topic:     notifybridge.TopicMachineBecameLab,
			Recipient: sg.UserID,
			Data:      map[string]any{"machineId": machineID.String(), "machineName": name},
		}); err != nil {
			return internalErr(err)
		}
	}
	return nil
}

// authorityJSON is MachineDetail.authority: the authority a machine has now, from its stored kind and owner.
func authorityJSON(m db.Machine) map[string]any {
	t := authorityTargetUser
	if m.Kind == kindLab {
		t = authorityTargetLab
	}
	return map[string]any{"type": t, "userId": m.OwnerUserID.String()}
}

// pendingAuthorityJSON is MachineDetail.pendingAuthorityChange: the open change of a machine, without its document,
// or nil. The caller decides whether to show it (full views only).
func (s *Server) pendingAuthorityJSON(ctx context.Context, q *db.Queries, m db.Machine) (any, error) {
	open, err := q.GetOpenAuthorityChangeForMachine(ctx, m.ID)
	if err != nil {
		if noRows(err) {
			return nil, nil
		}
		return nil, internalErr(err)
	}
	return s.authorityView(ctx, q, open, m, false)
}
