package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/chainentry"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// verifier is the WebAuthn expectation of this deployment (RP ID and origins, design 4.2, Q7).
// It is the only place that builds one. Now is Connect's clock, so session-key delegations expire by the same clock as every other check (PROTOCOL.md 12.3).
func (s *Server) policyVerifier() policy.Verifier {
	return policy.Verifier{RPID: s.cfg.WebAuthnRPID, Origins: s.cfg.WebAuthnOrigins, Now: s.now, MemberKey: s.memberKey}
}

// endedGrantIDs returns the grant IDs of a machine that were revoked or have expired. No later policy of either kind may
// name one again. The access changes know them for good; the rows of machine_grants are only kept for a while
// (PROTOCOL.md 12.30). hsulabd keeps the same list and refuses a version that names one. A row ends at its expiry, before
// the expiry job records the change, so nothing renews it in between.
func (s *Server) endedGrantIDs(ctx context.Context, q *db.Queries, machineID uuid.UUID, grants []db.MachineGrant) (map[string]struct{}, error) {
	ids, err := q.ListEndedGrantIDs(ctx, machineID)
	if err != nil {
		return nil, internalErr(err)
	}
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		out[id.String()] = struct{}{}
	}
	for _, g := range grants {
		if !grantActive(g, s.now()) {
			out[g.ID.String()] = struct{}{}
		}
	}
	return out, nil
}

// revokedKeysOf maps the key IDs of the revoked entries in one user's chain to their revocation position:
// the chain length at revocation and the canonical chain head at that length (PROTOCOL.md 12.1a).
func revokedKeysOf(rows []db.UserDeviceKey) (map[string]policy.RevokedKey, error) {
	out := map[string]policy.RevokedKey{}
	for _, k := range rows {
		if !k.RevokedAt.Valid {
			continue
		}
		seq := k.RevokedAtChainSeq.Int32
		head, err := headAtChainSeq(rows, seq)
		if err != nil {
			return nil, err
		}
		out[policy.KeyIDFor(k.PublicKey)] = policy.RevokedKey{ChainSeq: uint64(seq), HeadHash: head} //nolint:gosec // chain positions are small non-negative counters
	}
	return out, nil
}

// headAtChainSeq returns the canonical chain head at chain length n: the hash of the stored link at n-1.
// The stored links are append-only and replay from the root (chainOf), so the head is fixed by the rows.
func headAtChainSeq(rows []db.UserDeviceKey, n int32) (string, error) {
	head, err := devicechain.HeadAtChainSeq(rows, n)
	if err != nil {
		return "", internalErr(err)
	}
	return head, nil
}

// chainRootKeyID returns the key ID that names a chain (devicechain.Root).
func chainRootKeyID(rows []db.UserDeviceKey) (string, bool) {
	root, ok := devicechain.Root(rows)
	if !ok {
		return "", false
	}
	return policy.KeyIDFor(root.PublicKey), true
}

// checkGranteeRoot verifies that a user grantee's pinned chain root is that user's current root.
func checkGranteeRoot(ctx context.Context, q *db.Queries, g policy.Grantee) error {
	if g.Type != "user" {
		return nil
	}
	uid, err := uuid.Parse(g.ID)
	if err != nil {
		return unprocessable("document_invalid", "grantee id")
	}
	rows, err := q.ListDeviceKeysForUser(ctx, uid)
	if err != nil {
		return internalErr(err)
	}
	root, ok := chainRootKeyID(rows)
	if !ok || root != g.ChainRootKeyID {
		return unprocessable("grantee_chain_mismatch", "the grantee's chainRootKeyId is not the user's chain root")
	}
	return nil
}

// revokedSignerKeys returns the revoked keys of every pinned signer, by member: a revocation counts only for the member
// whose chain it names (PROTOCOL.md 12.35, rule 5). The verifier refuses new signatures by them and chain links from
// their position.
func revokedSignerKeys(ctx context.Context, q *db.Queries, signers []policy.SignerChain) (policy.Revocations, error) {
	out := policy.Revocations{}
	for _, sg := range signers {
		uid, err := uuid.Parse(sg.UserID)
		if err != nil {
			return nil, internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, uid)
		if err != nil {
			return nil, internalErr(err)
		}
		revoked, err := revokedKeysOf(rows)
		if err != nil {
			return nil, err
		}
		// Revoked browser session keys refuse like revoked chain keys (PROTOCOL.md 12.3.4). A session key never signs a
		// chain link, so its position plays no part in the replay.
		sessions, err := q.ListRevokedSessionKeysForUser(ctx, uid)
		if err != nil {
			return nil, internalErr(err)
		}
		for _, k := range sessions {
			if _, ok := revoked[k.KeyID]; !ok {
				revoked[k.KeyID] = policy.RevokedKey{}
			}
		}
		out[sg.UserID] = revoked
	}
	return out, nil
}

// currentState rebuilds the verifier's chain state from the stored envelope. The signer set of the
// current version is the set that may sign the next one.
func (s *Server) currentState(ctx context.Context, q *db.Queries, m db.Machine, grants []db.MachineGrant) (policy.MachineState, policy.MachinePolicy, error) {
	if len(m.PolicyEnvelope) == 0 {
		return policy.MachineState{}, policy.MachinePolicy{}, internalErr(fmt.Errorf("machine %s has no policy", m.ID))
	}
	env, err := policy.DecodeEnvelope(m.PolicyEnvelope)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, internalErr(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, internalErr(err)
	}
	doc, err := policy.MachinePolicyOf(raw)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, internalErr(err)
	}
	revokedKeys, err := revokedSignerKeys(ctx, q, doc.Signers)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, err
	}
	ended, err := s.endedGrantIDs(ctx, q, m.ID, grants)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, err
	}
	st := policy.MachineState{
		MachineID:    m.ID.String(),
		MachineKeyID: policy.KeyIDFor(m.PublicKey),
		OwnerUserID:  doc.OwnerUserID,
		Kind:         doc.Kind,
		Version:      uint64(m.PolicyVersion), //nolint:gosec // values bounded by validation or by the database type
		HeadHash:     m.PolicyHeadHash.String,
		Signers:      doc.Signers,
		Revoked:      ended,
		RevokedKeys:  revokedKeys,
		// The current version: the high-risk rule compares a new version with it, and a session-signed high-risk version
		// may not be dated before it (PROTOCOL.md 12.3.3).
		Previous: &doc,
	}
	// The machine key is pinned so that a local reset-lock version signed by it is accepted (I4 follow-ups).
	st, err = st.WithMachineKey(m.PublicKey)
	if err != nil {
		return policy.MachineState{}, policy.MachinePolicy{}, internalErr(err)
	}
	return st, doc, nil
}

// policyConflict maps the chain-position failures to 409 with the current head (openapi VersionConflict).
func policyConflict(m db.Machine, err error) error {
	return &problemError{
		status: http.StatusConflict, code: "policy_version_conflict", title: "Policy version conflict",
		detail: policy.CodeOf(err),
		extra: map[string]any{
			"currentVersion":  m.PolicyVersion,
			"currentHeadHash": textOrNil(m.PolicyHeadHash),
		},
	}
}

// rejectPolicy maps a verification failure to a 422 that names the rule (openapi Unprocessable).
func rejectPolicy(err error) error {
	code := policy.CodeOf(err)
	if code == "" {
		code = "document_invalid"
	}
	return unprocessable(code, err.Error())
}

// acceptPolicy verifies env against the stored chain, stores it, and applies what the new version drives. It runs
// inside q's transaction. requestGrants maps grant IDs introduced by an approval to the access request they answer.
func (s *Server) acceptPolicy(ctx context.Context, q *db.Queries, p principal, machineID uuid.UUID, env policy.Envelope, requestGrants map[string]uuid.UUID) (policy.MachinePolicy, error) {
	a, err := s.verifyAndStorePolicy(ctx, q, p, machineID, env)
	if err != nil {
		countPolicyUpload(err)
		return policy.MachinePolicy{}, err
	}
	if err := s.applyPolicyEffects(ctx, q, p, a, requestGrants); err != nil {
		countPolicyUpload(err)
		return policy.MachinePolicy{}, err
	}
	countPolicyUpload(nil)
	return a.doc, nil
}

// countPolicyUpload counts one offered policy version: accepted, or refused with its problem code ("internal" for a
// server error). A transaction that later rolls back still counts the attempt.
func countPolicyUpload(err error) {
	if err == nil {
		apimetrics.PolicyUploads.Inc("accepted", "")
		return
	}
	code := "internal"
	var pe *problemError
	if errors.As(err, &pe) && pe.status < 500 {
		code = promtext.Label(pe.code)
	}
	apimetrics.PolicyUploads.Inc("refused", code)
}

// acceptedPolicy is a policy version that verifyAndStorePolicy checked and stored, with what its effects need.
type acceptedPolicy struct {
	env       policy.Envelope
	canonical []byte
	doc       policy.MachinePolicy
	next      policy.MachineState
	// prev is the chain state before this version, and machine the row before it.
	prev    policy.MachineState
	machine db.Machine
	// grants are the machine's grants before this version.
	grants   []db.MachineGrant
	ownerID  uuid.UUID
	sessions sessionSigners
	// byMachineKey is a local reset-lock version (signed by the machine key).
	byMachineKey bool
}

// verifyAndStorePolicy verifies env against the stored chain and moves the machine's policy to it (compare-and-set on
// the version). It decides nothing else; applyPolicyEffects does the rest in the same transaction.
func (s *Server) verifyAndStorePolicy(ctx context.Context, q *db.Queries, p principal, machineID uuid.UUID, env policy.Envelope) (acceptedPolicy, error) {
	if len(env.Signatures) == 0 {
		return acceptedPolicy{}, unprocessable("no_signature", "envelope has no signatures")
	}
	// The chain lock comes before the machine lock, as in every transaction that takes both.
	if err := lockOwnChain(ctx, q, p); err != nil {
		return acceptedPolicy{}, err
	}
	sessions, err := s.checkSessionSignatures(ctx, q, p, env)
	if err != nil {
		return acceptedPolicy{}, err
	}
	// Ordered against revokeGrant and reductions: a grant revoked while this version is on its way is seen as revoked, so
	// the version is refused instead of adding an extension the revocation missed (PROTOCOL.md 12.29).
	if _, err := q.LockMachine(ctx, machineID); err != nil {
		if noRows(err) {
			return acceptedPolicy{}, notFound()
		}
		return acceptedPolicy{}, internalErr(err)
	}
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		return acceptedPolicy{}, internalErr(err)
	}
	grants, err := q.ListGrantsForMachine(ctx, machineID)
	if err != nil {
		return acceptedPolicy{}, internalErr(err)
	}
	st, _, err := s.currentState(ctx, q, m, grants)
	if err != nil {
		return acceptedPolicy{}, err
	}
	doc, next, err := st.AcceptPolicy(env, s.policyVerifier(), s.now())
	if err != nil {
		switch policy.CodeOf(err) {
		case policy.CodePolicyRollback, policy.CodePolicyVersionGap, policy.CodePolicyPrevHashMismatch:
			return acceptedPolicy{}, policyConflict(m, err)
		}
		return acceptedPolicy{}, rejectPolicy(err)
	}
	// A reset-lock version (signed by the machine key) replaces the signers. Connect accepts it only when the new signers
	// are the machine's owner (PERSONAL) or current administrators (LAB), so a local reset cannot hand a machine to
	// another account (PROTOCOL.md 12.1, G).
	ownerID, err := uuid.Parse(doc.OwnerUserID)
	if err != nil {
		return acceptedPolicy{}, internalErr(err)
	}
	// Every other version is signed by the member who uploads it, so what it introduces is recorded under one member.
	byMachineKey := len(env.Signatures) == 1 && st.SignedByMachineKey(env)
	if byMachineKey {
		err = s.checkResetSigners(ctx, q, doc.Kind, ownerID, doc.Signers)
	} else {
		_, err = requireNewSignature(ctx, q, p.UserID, env, forbidden("not_a_signer"))
	}
	if err != nil {
		return acceptedPolicy{}, err
	}
	// A protective limit, not a quota: Portal takes at most 64 services per machine (P5 services_changed).
	if len(doc.Services) > machineevents.MaxServicesPerEvent {
		return acceptedPolicy{}, unprocessable("too_many_services", "a machine has at most 64 services")
	}
	canonical, err := chainentry.FlattenProofs(env).Canonical()
	if err != nil {
		return acceptedPolicy{}, internalErr(err)
	}
	_, err = q.UpdateMachinePolicy(ctx, db.UpdateMachinePolicyParams{
		NextVersion:     int64(next.Version), //nolint:gosec // values bounded by validation or by the database type
		HeadHash:        pgtype.Text{String: next.HeadHash, Valid: true},
		Envelope:        canonical,
		ID:              machineID,
		ExpectedVersion: m.PolicyVersion,
	})
	if err != nil {
		if noRows(err) {
			// Another writer moved the chain between the read and the compare-and-set.
			current, rerr := q.GetMachine(ctx, machineID)
			if rerr != nil {
				return acceptedPolicy{}, internalErr(rerr)
			}
			return acceptedPolicy{}, policyConflict(current, errors.New("concurrent update"))
		}
		return acceptedPolicy{}, internalErr(err)
	}
	return acceptedPolicy{
		env: env, canonical: canonical, doc: doc, next: next, prev: st, machine: m, grants: grants, ownerID: ownerID,
		sessions: sessions, byMachineKey: byMachineKey,
	}, nil
}

// applyPolicyEffects applies what a stored version drives: authority, the grant and service mirror, routes, Portal's
// service set, the history, superseded reductions, the feed item, the audit and the signing notices.
func (s *Server) applyPolicyEffects(ctx context.Context, q *db.Queries, p principal, a acceptedPolicy, requestGrants map[string]uuid.UUID) error {
	actor := p.UserID
	machineID, m, doc, next, env, ownerID := a.machine.ID, a.machine, a.doc, a.next, a.env, a.ownerID
	// An accepted change of authority moves the machine's kind and owner in the same transaction as its version
	// (PROTOCOL.md 12.1b). The policy verifier has already checked the acceptance (or the local reset).
	if doc.AuthorityChange != nil {
		if _, err := q.SetMachineAuthority(ctx, db.SetMachineAuthorityParams{ID: machineID, Kind: doc.Kind, OwnerUserID: ownerID}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, actor, &machineID, "machine.authority_changed", machineID.String(), map[string]any{
			"fromKind": m.Kind, "fromOwnerUserId": m.OwnerUserID.String(), "toKind": doc.Kind, "toOwnerUserId": ownerID.String(),
			"version": next.Version, "viaReset": a.byMachineKey,
		}); err != nil {
			return err
		}
		// The open change of this machine is applied by this version, whichever path carried it (PROTOCOL.md 12.1b).
		if _, err := q.EndOpenAuthorityChangesForMachine(ctx, db.EndOpenAuthorityChangesForMachineParams{
			Status: authorityApplied, AppliedVersion: pgtype.Int8{Int64: int64(next.Version), Valid: true}, //nolint:gosec // versions are small counters
			DecidedByUserID: uuid.NullUUID{UUID: actor, Valid: actor != uuid.Nil}, MachineID: machineID,
		}); err != nil {
			return internalErr(err)
		}
		if doc.Kind == kindLab && m.Kind != kindLab {
			if err := s.notifyMachineBecameLab(ctx, q, machineID, m.Name, next.Version); err != nil {
				return err
			}
		}
	}
	// A local reset-lock version replaces the signers. The replaced ones are told too (PROTOCOL.md 12.1, I5).
	var replaced []policy.SignerChain
	if a.byMachineKey {
		replaced = a.prev.Signers
	}
	before, err := q.ListMachineServices(ctx, machineID)
	if err != nil {
		return internalErr(err)
	}
	if err := s.mirrorPolicy(ctx, q, actor, machineID, doc, a.grants, requestGrants, next.Version, env.Signatures[0].KeyID, replaced); err != nil {
		return err
	}
	// The route port is the signed service port (PROTOCOL.md 8.5). A policy that changes a port announces the routes of
	// that service again, so the relay and the daemon never keep the old port.
	if err := s.reannounceChangedPorts(ctx, q, machineID, before, doc.Services); err != nil {
		return err
	}
	// Portal learns the service set and the publicRoute flags of every accepted change (P5, services_changed).
	if after := serviceStatesOf(doc.Services); !machineevents.SameServices(machineevents.ServiceStates(before), after) {
		// A set Portal cannot take (over 64 services) is logged and not sent. It must not block the accepted policy.
		err := machineevents.EnqueueServicesChanged(ctx, q, machineID, m.OwnerUserID, int64(next.Version), after) //nolint:gosec // versions are small counters
		if errors.Is(err, machineevents.ErrServicesInvalid) {
			s.log.Error("services not sent to portal", "code", "services_invalid", "machine", machineID.String(), "error", err.Error())
		} else if err != nil {
			return internalErr(err)
		}
	}
	if err := s.recordPolicyVersion(ctx, q, actor, machineID, next.Version, next.HeadHash, env.Signatures[0].KeyID, a.canonical, doc.IssuedAt.Time); err != nil {
		return err
	}
	feedPayload := map[string]any{
		"version":  next.Version,
		"headHash": next.HeadHash,
		"envelope": string(a.canonical),
	}
	policySeq, err := store.AppendFeed(ctx, q, "policy", &machineID, feedPayload)
	if err != nil {
		return internalErr(err)
	}
	// The version supersedes every reduction Connect accepted before it (PROTOCOL.md 12.20).
	if err := s.clearReductions(ctx, q, machineID, policySeq); err != nil {
		return err
	}
	if err := s.audit(ctx, q, actor, &machineID, "policy.accepted", fmt.Sprintf("version %d", next.Version), map[string]any{"version": next.Version}); err != nil {
		return err
	}
	if err := s.recordSessionSigned(ctx, q, p, a.sessions, &machineID, policy.HighRisk(a.prev.Previous, doc)); err != nil {
		return err
	}
	if err := s.recordAutomationSigned(ctx, q, env, &machineID); err != nil {
		return err
	}
	return nil
}

// mirrorPolicy copies services and grants of an accepted document into the mirror tables. Grants
// that disappear from the document are revoked on the server and reported on the feed.
// signedBy is the key ID of the signer that introduced this version, and actor the member who signed and uploaded it (or
// only uploaded it, for a reset by the machine key). Grants new in it record both.
// replaced are the signers a local reset-lock version replaced; they are notified of grants it adds.
func (s *Server) mirrorPolicy(ctx context.Context, q *db.Queries, actor, machineID uuid.UUID, doc policy.MachinePolicy, before []db.MachineGrant, requestGrants map[string]uuid.UUID, version uint64, signedBy string, replaced []policy.SignerChain) error {
	if err := q.DeleteMachineServices(ctx, machineID); err != nil {
		return internalErr(err)
	}
	for _, svc := range doc.Services {
		if err := q.InsertMachineService(ctx, db.InsertMachineServiceParams{
			MachineID: machineID, Name: svc.Name, Protocol: svc.Protocol, Port: int32(svc.Port), PublicRoute: svc.PublicRoute, //nolint:gosec // values bounded by validation or by the database type
		}); err != nil {
			return internalErr(err)
		}
	}
	inDoc := map[string]bool{}
	activeBefore := map[string]bool{}
	for _, g := range before {
		if !g.RevokedAt.Valid {
			activeBefore[g.ID.String()] = true
		}
	}
	for _, g := range doc.Grants {
		gid, err := uuid.Parse(g.ID)
		if err != nil {
			return unprocessable("document_invalid", "grant id")
		}
		inDoc[g.ID] = true
		arg := db.UpsertPolicyGrantParams{
			ID:            gid,
			MachineID:     machineID,
			Permissions:   g.Permissions,
			SshAccounts:   g.SSHAccounts,
			PolicyVersion: int64(version), //nolint:gosec // values bounded by validation or by the database type
		}
		if g.ExpiresAt != nil {
			arg.ExpiresAt = pgtype.Timestamptz{Time: g.ExpiresAt.Time, Valid: true}
		}
		if g.Grantee.Type == "user" {
			arg.GranteeUserID = uuid.NullUUID{UUID: uuid.MustParse(g.Grantee.ID), Valid: true}
		} else {
			arg.GranteeRoleID = uuid.NullUUID{UUID: uuid.MustParse(g.Grantee.ID), Valid: true}
		}
		if g.DeviceKey != "" {
			dk, err := deviceKeyForKeyID(ctx, q, uuid.MustParse(g.Grantee.ID), g.Grantee.Type == "user", g.DeviceKey)
			if err != nil {
				return err
			}
			arg.DeviceKeyID = uuid.NullUUID{UUID: dk, Valid: true}
		}
		if rid, ok := requestGrants[g.ID]; ok {
			arg.RequestID = uuid.NullUUID{UUID: rid, Valid: true}
		}
		if err := checkGranteeRoot(ctx, q, g.Grantee); err != nil {
			return err
		}
		if err := q.UpsertPolicyGrant(ctx, arg); err != nil {
			return internalErr(err)
		}
		if !activeBefore[g.ID] {
			if err := s.notifyGrantAdded(ctx, q, machineID, doc, g, replaced); err != nil {
				return err
			}
		}
		if err := q.SetGrantIntroducedBy(ctx, db.SetGrantIntroducedByParams{
			ID: gid, IntroducedByKeyID: pgtype.Text{String: signedBy, Valid: signedBy != ""}, IntroducedByUserID: uuid.NullUUID{UUID: actor, Valid: true},
		}); err != nil {
			return internalErr(err)
		}
	}
	for _, g := range before {
		// An expired grant has already ended and was recorded as expired. Leaving it out revokes nothing.
		if inDoc[g.ID.String()] || !grantActive(g, s.now()) {
			continue
		}
		if _, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: g.ID, MachineID: machineID, RevokedByID: uuid.NullUUID{UUID: actor, Valid: true}}); err != nil {
			if noRows(err) {
				continue
			}
			return internalErr(err)
		}
		if _, err := accesschange.Record(ctx, q, accesschange.Change{
			Kind: accesschange.KindGrantRevoked, MachineID: machineID, GrantID: g.ID, Reason: "policy", Actor: actor, ServerTime: s.now(),
		}); err != nil {
			return internalErr(err)
		}
		// A grantee dropped from the policy loses its SSH on this machine: their browser terminals there end (12.8).
		if g.GranteeUserID.Valid && slices.Contains(g.Permissions, permSSH) {
			mid := machineID
			if _, err := sessionkeys.RevokeTerminalsForRights(ctx, q, g.GranteeUserID.UUID, &mid); err != nil {
				return internalErr(err)
			}
		}
	}
	return nil
}

// deviceKeyForKeyID finds the chain entry of a user whose key ID matches a grant's deviceKey.
func deviceKeyForKeyID(ctx context.Context, q *db.Queries, userID uuid.UUID, isUser bool, keyID string) (uuid.UUID, error) {
	if !isUser {
		return uuid.Nil, unprocessable("device_key_unknown", "device-bound grants must name a user")
	}
	keys, err := q.ListDeviceKeysForUser(ctx, userID)
	if err != nil {
		return uuid.Nil, internalErr(err)
	}
	for _, k := range keys {
		if policy.KeyIDFor(k.PublicKey) == keyID {
			return k.ID, nil
		}
	}
	return uuid.Nil, unprocessable("device_key_unknown", "deviceKey is not in the grantee's chain")
}

// audit appends an audit event in the caller's transaction, so a state change and its audit row
// commit or roll back together. Details never contain keys, tokens or payloads.
func (s *Server) audit(ctx context.Context, q *db.Queries, actor uuid.UUID, machineID *uuid.UUID, action, subject string, detail map[string]any) error {
	var raw []byte
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			return internalErr(err)
		}
		raw = b
	}
	arg := db.InsertAuditEventParams{Action: action, Subject: pgtextOrNull(subject), Detail: raw}
	if actor != uuid.Nil {
		arg.ActorUserID = uuid.NullUUID{UUID: actor, Valid: true}
	}
	if machineID != nil {
		arg.MachineID = uuid.NullUUID{UUID: *machineID, Valid: true}
	}
	if err := q.InsertAuditEvent(ctx, arg); err != nil {
		return internalErr(err)
	}
	return nil
}

func pgtextOrNull(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

// policyUpload handles POST /machines/{id}/policy.
func (s *Server) uploadPolicy(w http.ResponseWriter, r *http.Request, p principal) {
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
	env, err := readEnvelope(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	if isMeshPolicy(env) {
		s.uploadMeshPolicy(w, r, p, id, env)
		return
	}
	var doc policy.MachinePolicy
	err = s.st.InTx(r.Context(), func(q *db.Queries) error {
		d, err := s.acceptPolicy(r.Context(), q, p, id, env, nil)
		doc = d
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"machineId": id.String(), "version": doc.Version, "headHash": policy.HashBase64URL(mustPayload(env)),
	})
}

// readEnvelope reads a signed envelope and enforces the strict envelope decoding of pkg/policy.
func readEnvelope(r *http.Request) (policy.Envelope, error) {
	raw, err := readRaw(r)
	if err != nil {
		return policy.Envelope{}, err
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return policy.Envelope{}, unprocessable("document_invalid", "envelope: "+err.Error())
	}
	return env, nil
}

func mustPayload(env policy.Envelope) []byte {
	b, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return nil
	}
	return b
}

// policyDraft handles GET /machines/{id}/policy/draft. The draft is the current document with the
// next version and head; the client re-validates and signs it. It adds no changes by itself.
func (s *Server) policyDraft(w http.ResponseWriter, r *http.Request, p principal) {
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
	doc, err := s.draftFromState(ctx, s.st.Queries(), a)
	if err != nil {
		s.fail(w, err)
		return
	}
	var draft any = doc
	var rules rulesDraft
	address := ""
	if r.URL.Query().Get("format") == "mesh" {
		if rules, err = s.meshDraft(ctx, s.st.Queries(), a, doc); err != nil {
			s.fail(w, err)
			return
		}
		draft = rules.policy
		if a.machine.Kind == kindLab {
			pin, err := s.meshAdmin(ctx, s.st.Queries(), p)
			if err != nil {
				s.fail(w, err)
				return
			}
			doc.Signers = []policy.SignerChain{pin}
		}
		doc.Version, doc.PrevHash = rules.policy.Version, rules.policy.PrevHash
		if address, err = meshAddress(ctx, s.st.Queries(), id); err != nil {
			s.fail(w, err)
			return
		}
	}
	raw, err := jcs.Marshal(draft)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	out := map[string]any{
		"machineId": id.String(),
		"version":   doc.Version,
		"prevHash":  doc.PrevHash,
		"payload":   policy.EncodeBase64URL(raw),
		"challenge": policy.HashBase64URL(raw),
		"signers":   doc.Signers,
	}
	if rules.needsReview {
		out["enrollmentChanged"] = true
	}
	if rules.signerRevoked {
		out["signerRevoked"] = true
	}
	if address != "" {
		// Shown next to the draft. It is not part of what the signer approves.
		out["address"] = address
	}
	// The caller's chain proof travels with the envelope when the caller signs for a pinned chain (PROTOCOL.md 12.1a).
	proof, ok, err := s.signerChainProof(ctx, p, doc.Signers)
	if err != nil {
		s.fail(w, err)
		return
	}
	if ok {
		out["chains"] = []policy.ChainProof{proof}
	}
	writeJSON(w, http.StatusOK, out)
}

// signerChainProof returns the caller's chain proof, when the caller's root is a pinned signer: the shortest prefix of
// the chain that proves every key that may sign (devicechain.SignerProofLength), not the MACHINE entries enrolled after
// them. The chain counts every link, revoked ones included, and must fit the protocol limit (policy.MaxChainLinks): a
// longer chain fails with chain_too_long instead of silently omitting the proof the caller needs to sign.
func (s *Server) signerChainProof(ctx context.Context, p principal, signers []policy.SignerChain) (policy.ChainProof, bool, error) {
	rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		return policy.ChainProof{}, false, internalErr(err)
	}
	if len(rows) == 0 {
		return policy.ChainProof{}, false, nil
	}
	root, ok := chainRootKeyID(rows)
	if !ok {
		return policy.ChainProof{}, false, nil
	}
	pinned := false
	for _, sg := range signers {
		if sg.UserID == p.UserID.String() && sg.RootKeyID == root {
			pinned = true
		}
	}
	if !pinned {
		return policy.ChainProof{}, false, nil
	}
	n, err := devicechain.SignerProofLength(rows)
	if err != nil {
		return policy.ChainProof{}, false, internalErr(err)
	}
	if n == 0 {
		return policy.ChainProof{}, false, nil
	}
	if n > policy.MaxChainLinks {
		return policy.ChainProof{}, false, unprocessable("chain_too_long",
			fmt.Sprintf("a device chain proof holds at most %d links; this one needs %d", policy.MaxChainLinks, n))
	}
	links, err := devicechain.Links(rows[:n])
	if err != nil {
		return policy.ChainProof{}, false, internalErr(err)
	}
	return policy.ChainProof{Links: links}, true, nil
}

// checkResetSigners requires every signer of a reset-lock version to be the owner of the machine (PERSONAL), or an
// active administrator (LAB, where the genesis signers are the administrators too, enrollment.go genesisSigners).
//
// The target is the authority the version names (PROTOCOL.md 12.1b): a reset may move a machine to a new owner, whose
// chain is then its only signer, or to the lab.
func (s *Server) checkResetSigners(ctx context.Context, q *db.Queries, kind string, ownerUserID uuid.UUID, signers []policy.SignerChain) error {
	allowed := map[string]bool{}
	if kind == kindLab {
		pins, err := s.trustedPins(ctx, q)
		if err != nil {
			return internalErr(err)
		}
		for _, sg := range pins {
			allowed[sg.UserID] = true
		}
	} else {
		allowed[ownerUserID.String()] = true
	}
	for _, sg := range signers {
		if !allowed[sg.UserID] {
			return unprocessable("reset_signer_not_owner", "a local reset may only name the owner (or, for a lab, an administrator) as signer")
		}
	}
	return nil
}

// reannounceChangedPorts queues a route_attach for every route of a service whose port the new policy changed (or
// that the policy adds). The item carries the signed port, and the relay sends it to the daemon as a RouteAttach.
func (s *Server) reannounceChangedPorts(ctx context.Context, q *db.Queries, machineID uuid.UUID, before []db.MachineService, services []policy.Service) error {
	old := map[string]int{}
	for _, b := range before {
		old[b.Name] = int(b.Port)
	}
	for _, svc := range services {
		if prev, ok := old[svc.Name]; ok && prev == svc.Port {
			continue
		}
		routes, err := q.ListRoutesForService(ctx, db.ListRoutesForServiceParams{MachineID: machineID, Service: svc.Name})
		if err != nil {
			return internalErr(err)
		}
		for _, rt := range routes {
			mid := machineID
			if _, err := store.AppendFeed(ctx, q, "route_attach", &mid, map[string]any{
				"routeId": rt.RouteID.String(), "service": rt.Service, "port": svc.Port,
			}); err != nil {
				return internalErr(err)
			}
		}
	}
	return nil
}

// serviceStatesOf converts the services of a verified policy document for the P5 events.
func serviceStatesOf(services []policy.Service) []machineevents.ServiceState {
	out := make([]machineevents.ServiceState, 0, len(services))
	for _, svc := range services {
		out = append(out, machineevents.ServiceState{Name: svc.Name, PublicRoute: svc.PublicRoute})
	}
	return out
}
