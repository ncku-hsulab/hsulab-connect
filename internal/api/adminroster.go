package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The signed administrator roster (hsulab.admin-roster/1, PROTOCOL.md 3.5.6). Connect verifies each version with
// hsulab-connect-protocol and stores it; it never signs one. Machines pin the hash of version 1 in their release and
// Portal derives its administrator role from the latest version, which Connect delivers (internal/adminroster).

// rosterConflict is a 409 with the stable code and optional fields (the usual conflict() has none).
func rosterConflict(code, detail string, extra map[string]any) error {
	return &problemError{status: http.StatusConflict, code: code, title: "Conflict", detail: detail, extra: extra}
}

// rosterUserIDs renders user IDs for a problem body.
func rosterUserIDs(ids []string) map[string]any {
	if ids == nil {
		ids = []string{}
	}
	return map[string]any{"userIds": ids}
}

// rosterVersionConflict maps a chain-position failure to 409 with the stored head (the roster counterpart of policyConflict).
func rosterVersionConflict(cur *db.AdminRosterVersion, err error) error {
	extra := map[string]any{"currentVersion": int64(0), "currentHeadHash": nil}
	if cur != nil {
		extra["currentVersion"] = cur.Version
		extra["currentHeadHash"] = cur.Hash
	}
	return &problemError{
		status: http.StatusConflict, code: "roster_version_conflict", title: "Roster version conflict",
		detail: policy.CodeOf(err), extra: extra,
	}
}

// rejectRoster maps a verification failure to 422 with the protocol's code (or to the conflict above for chain position).
func rejectRoster(cur *db.AdminRosterVersion, err error) error {
	switch policy.CodeOf(err) {
	case policy.CodePolicyRollback, policy.CodePolicyVersionGap, policy.CodePolicyPrevHashMismatch:
		return rosterVersionConflict(cur, err)
	}
	code := policy.CodeOf(err)
	if code == policy.CodeRosterAdminUnsignable {
		return unprocessable(code, rosterAdminUnsignableMessage)
	}
	if code == "" {
		code = "document_invalid"
	}
	return unprocessable(code, err.Error())
}

// rosterAdminUnsignableMessage is shown when a listed administrator has no Passkey chain proof.
const rosterAdminUnsignableMessage = "名單上每位管理員都需要 Passkey。"

// rosterStateOf decodes a stored version into the verifier's state and its document.
func rosterStateOf(row db.AdminRosterVersion) (policy.RosterState, error) {
	env, err := policy.DecodeEnvelope(row.Envelope)
	if err != nil {
		return policy.RosterState{}, internalErr(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.RosterState{}, internalErr(err)
	}
	var doc policy.AdminRoster
	if err := json.Unmarshal(raw, &doc); err != nil {
		return policy.RosterState{}, internalErr(err)
	}
	return policy.RosterState{
		Version: uint64(row.Version), Hash: row.Hash, Admins: doc.Admins, RevokedSigners: doc.RevokedSigners, //nolint:gosec // versions are small counters
		IssuedAt: doc.IssuedAt,
	}, nil
}

// latestRoster returns the stored current version, or nil before the genesis.
func latestRoster(ctx context.Context, q *db.Queries) (*db.AdminRosterVersion, error) {
	row, err := q.GetLatestAdminRosterVersion(ctx)
	if err != nil {
		if noRows(err) {
			return nil, nil
		}
		return nil, internalErr(err)
	}
	return &row, nil
}

// rosterPins resolves the pinned chain of every user (sorted by userId) with adminroster.Pins, the one rule for administrator
// roots. Three 409s, each listing every user concerned, in this order: admin_has_no_chain, admin_root_not_passkey (M3),
// admin_root_not_in_portal (H3). Drafts and submits refuse on any of them; trust decisions leave those users out.
func rosterPins(ctx context.Context, q *db.Queries, ids []uuid.UUID) ([]policy.SignerChain, error) {
	pins, rej, err := adminroster.Pins(ctx, q, ids)
	if err != nil {
		return nil, internalErr(err)
	}
	switch {
	case len(rej.NoChain) > 0:
		return nil, rosterConflict("admin_has_no_chain", "an administrator has no active chain to sign with", rosterUserIDs(rej.NoChain))
	case len(rej.NotPasskey) > 0:
		return nil, rosterConflict("admin_root_not_passkey", "an administrator's chain root must be a Passkey", rosterUserIDs(rej.NotPasskey))
	case len(rej.NotPortal) > 0:
		return nil, rosterConflict("admin_root_not_in_portal", "an administrator's chain root is not one of the Passkeys Portal lists for the user", rosterUserIDs(rej.NotPortal))
	}
	return pins, nil
}

// checkRosterTrust is the gate of a roster draft or submit. With no roster stored it passes: the genesis is the only roster
// that can be created then, and its acceptance verifies the stored chain (and the pin) in the same transaction. With a roster
// stored, the stored chain must verify (H-7 applies).
func (s *Server) checkRosterTrust(ctx context.Context, q *db.Queries) error {
	if _, err := q.GetLatestAdminRosterVersion(ctx); store.IsNoRows(err) {
		return nil
	} else if err != nil {
		return internalErr(err)
	}
	return s.trust.Check(ctx, q)
}

// trustErr maps a refused trust decision to 503 admin_roster_unverified (fail closed). Other errors pass through.
func (s *Server) trustErr(err error) error {
	if errors.Is(err, adminroster.ErrUnverified) {
		return &problemError{
			status: http.StatusServiceUnavailable, code: "admin_roster_unverified",
			title: "The administrator roster does not verify; administrator decisions are refused",
		}
	}
	return err
}

// rosterIssuedMaxAge and issuedAtFutureSkew bound a roster version's issuedAt at acceptance. The protocol no longer
// checks the clock when a stored chain is replayed, so acceptance is the only place a stale version is refused.
const rosterIssuedMaxAge = 2 * time.Minute

// checkIssuedAtRecent requires issuedAt to be at most rosterIssuedMaxAge before, and issuedAtFutureSkew after, Connect's clock.
func (s *Server) checkIssuedAtRecent(issued time.Time) error {
	d := s.now().Sub(issued)
	if d > rosterIssuedMaxAge || d < -issuedAtFutureSkew {
		return unprocessable("issued_at_not_recent", "the roster's issuedAt must be at most 2 minutes old and at most 30 seconds ahead of Connect's clock")
	}
	return nil
}

// checkRosterMembers applies the directory rules to the administrators of one version. Every pinned root must still be the
// user's active chain root. The genesis must name exactly the directory's administrators (ACTIVE, not automation). A later
// version needs every user ACTIVE and not automation, at least one administrator, and a set that differs from previous.
func checkRosterMembers(ctx context.Context, q *db.Queries, genesis bool, admins, previous []policy.SignerChain) error {
	ids := make([]uuid.UUID, 0, len(admins))
	for _, a := range admins {
		id, err := uuid.Parse(a.UserID)
		if err != nil {
			return unprocessable("document_invalid", "roster userId")
		}
		ids = append(ids, id)
	}
	pins, err := rosterPins(ctx, q, ids)
	if err != nil {
		return err
	}
	var rootMismatch []string
	for _, a := range admins {
		if !slices.ContainsFunc(pins, func(p policy.SignerChain) bool { return p == a }) {
			rootMismatch = append(rootMismatch, a.UserID)
		}
	}
	if len(rootMismatch) > 0 {
		return unprocessable("roster_root_mismatch", "an administrator's chainRootKeyId is not its active chain root")
	}
	if genesis {
		directory, err := q.ListRosterAdminUsers(ctx)
		if err != nil {
			return internalErr(err)
		}
		want := make([]string, 0, len(directory))
		for _, u := range directory {
			want = append(want, u.ID.String())
		}
		got := make([]string, 0, len(admins))
		for _, a := range admins {
			got = append(got, a.UserID)
		}
		if !slices.Equal(sortedStrings(want), sortedStrings(got)) {
			diff := symmetricDiff(want, got)
			return rosterConflict("roster_genesis_mismatch", "the genesis must name exactly the current administrators", rosterUserIDs(diff))
		}
		return nil
	}
	if len(admins) == 0 {
		return rosterConflict("roster_admin_invalid", "at least one administrator must remain", rosterUserIDs(nil))
	}
	var invalid []string
	for _, a := range admins {
		u, err := q.GetDirectoryUser(ctx, uuid.MustParse(a.UserID))
		if err != nil {
			if noRows(err) {
				invalid = append(invalid, a.UserID)
				continue
			}
			return internalErr(err)
		}
		if u.Status != "ACTIVE" || u.Automation {
			invalid = append(invalid, a.UserID)
		}
	}
	if len(invalid) > 0 {
		return rosterConflict("roster_admin_invalid", "every administrator must be an active, non-automation user", rosterUserIDs(invalid))
	}
	if slices.Equal(admins, previous) {
		return rosterConflict("roster_unchanged", "the administrators are the same as in the current version", rosterUserIDs(nil))
	}
	return nil
}

// sortedStrings returns a sorted copy.
func sortedStrings(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// symmetricDiff returns the IDs in exactly one of the two lists, sorted.
func symmetricDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

// rosterAdminIDs parses the userIds of a draft request: non-empty ones are unique, and at most MaxRosterAdmins.
func rosterAdminIDs(raw []string) ([]uuid.UUID, error) {
	if len(raw) > policy.MaxRosterAdmins {
		return nil, badRequest("bad_request", fmt.Sprintf("at most %d administrators", policy.MaxRosterAdmins))
	}
	out := make([]uuid.UUID, 0, len(raw))
	for _, s := range raw {
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, badRequest("bad_request", "admins must be user IDs")
		}
		if slices.Contains(out, id) {
			return nil, badRequest("bad_request", "admins must be unique")
		}
		out = append(out, id)
	}
	return out, nil
}

// requireRosterAdmin allows the roster to be read or changed by a directory administrator only (automation accounts
// never sign administrator changes).
func (s *Server) requireRosterAdmin(ctx context.Context, q *db.Queries, p principal) error {
	du, err := q.GetDirectoryUser(ctx, p.UserID)
	if err != nil {
		return internalErr(err)
	}
	if du.Automation {
		return forbidden("automation_account")
	}
	if _, err := q.GetLatestAdminRosterVersion(ctx); store.IsNoRows(err) {
		// Bootstrap: no roster exists, so no roster administrator exists yet. Portal's flag names the genesis signers
		// and the pinned genesis hash decides which genesis is accepted.
		if !du.Admin || du.Status != statusActive {
			return forbidden("admin_required")
		}
		return nil
	} else if err != nil {
		return internalErr(err)
	}
	if p.Admin {
		return nil
	}
	// A roster that does not verify is reported as such (503), not as a missing role.
	if err := s.trust.Check(ctx, q); err != nil {
		return s.trustErr(err)
	}
	return forbidden("admin_required")
}

// listAdminRoster handles GET /admin-roster. Everyone who may read the roster gets the current version's number, hash and
// administrator user IDs. The chain itself (every envelope), the administrators' key IDs and revoked signers, the pending
// version and the unsigned revocation templates with chain proofs are for verified roster administrators only (before the
// genesis: the directory administrators who may draft it). Everyone else gets those fields empty.
func (s *Server) listAdminRoster(w http.ResponseWriter, r *http.Request, viewer principal) {
	ctx := r.Context()
	q := s.st.Queries()
	rows, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	var st policy.RosterState
	if len(rows) > 0 {
		st, err = rosterStateOf(rows[len(rows)-1])
		if err != nil {
			s.fail(w, err)
			return
		}
	}
	detail, err := s.rosterDetailAllowed(ctx, q, viewer, st, len(rows) == 0)
	if err != nil {
		s.fail(w, err)
		return
	}
	versions := []json.RawMessage{}
	var current any
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		if detail {
			for _, row := range rows {
				versions = append(versions, json.RawMessage(row.Envelope))
			}
			current = map[string]any{"version": last.Version, "hash": last.Hash, "admins": st.Admins, "revokedSigners": st.RevokedSigners}
		} else {
			current = map[string]any{"version": last.Version, "hash": last.Hash, "admins": adminUserIDs(st.Admins)}
		}
	}
	listed := []policy.RevokedSigner{}
	pending := []policy.RevokedSigner{}
	unsigned := []map[string]any{}
	var waiting map[string]any
	if detail {
		listed = st.RevokedSigners
		// Pending: a revoked key of an administrator (now or before) that the current version does not list. An administrator
		// signs a new version to add it.
		history, err := adminroster.AdminHistory(ctx, q)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		records, err := adminroster.LoadRevokedKeys(ctx, q)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		pending = adminroster.PendingRevokedSigners(listed, history, records)
		// Unsigned revocations (legacy rows, and any system path before C-2): listed with the document template and the chain
		// proofs an administrator needs to sign one. They are not delivered to daemons or Portal until signed.
		rosterNow, err := s.currentRosterOrZero(ctx, q)
		if err != nil {
			s.fail(w, err)
			return
		}
		unsigned, err = s.unsignedRevocationsView(ctx, records, rosterNow, &viewer)
		if err != nil {
			s.fail(w, err)
			return
		}
		waiting, err = s.pendingRosterView(ctx, q)
		if err != nil {
			s.fail(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"versions": versions, "current": current,
		"revokedSigners": listed, "pendingRevokedSigners": pending, "unsignedRevocations": unsigned,
		"pending": waiting,
	})
}

// rosterDetailAllowed reports whether the viewer may read the roster's detail (see listAdminRoster). With a roster, the
// viewer must be one of its administrators and the roster must verify. Before the genesis, the viewer must be an active
// directory administrator (the same people who may draft the genesis; automation accounts never).
func (s *Server) rosterDetailAllowed(ctx context.Context, q *db.Queries, viewer principal, st policy.RosterState, genesis bool) (bool, error) {
	if genesis {
		du, err := q.GetDirectoryUser(ctx, viewer.UserID)
		if store.IsNoRows(err) {
			return false, nil
		}
		if err != nil {
			return false, internalErr(err)
		}
		return du.Admin && du.Status == statusActive && !du.Automation, nil
	}
	if err := s.trust.Check(ctx, q); err != nil {
		if errors.Is(err, adminroster.ErrUnverified) {
			return false, nil
		}
		return false, internalErr(err)
	}
	for _, a := range st.Admins {
		if a.UserID == viewer.UserID.String() {
			return true, nil
		}
	}
	return false, nil
}

// adminUserIDs lists the administrators' user IDs only (no root key IDs).
func adminUserIDs(admins []policy.SignerChain) []string {
	ids := make([]string, 0, len(admins))
	for _, a := range admins {
		ids = append(ids, a.UserID)
	}
	return ids
}

// draftAdminRoster handles POST /admin-roster/drafts: the signable next version for the administrators named. The
// response names who may sign it (the previous administrators, or the genesis's own list) and carries the caller's chain
// proof when the caller is one of them.
func (s *Server) draftAdminRoster(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	if err := s.requireRosterAdmin(ctx, q, p); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.checkRosterTrust(ctx, q); err != nil {
		s.fail(w, s.trustErr(err))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Admins []string `json:"admins"`
	}
	if err := decodeStrictJSON(raw, &body); err != nil {
		s.fail(w, badRequest("bad_request", "body must be {\"admins\": [userId]}"))
		return
	}
	ids, err := rosterAdminIDs(body.Admins)
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(ids) == 0 {
		s.fail(w, rosterConflict("roster_admin_invalid", "at least one administrator must remain", rosterUserIDs(nil)))
		return
	}
	cur, err := latestRoster(ctx, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	admins, err := rosterPins(ctx, q, ids)
	if err != nil {
		s.fail(w, err)
		return
	}
	var previous []policy.SignerChain
	var prev policy.RosterState
	if cur != nil {
		prev, err = rosterStateOf(*cur)
		if err != nil {
			s.fail(w, err)
			return
		}
		previous = prev.Admins
	}
	if err := checkRosterMembers(ctx, q, cur == nil, admins, previous); err != nil {
		s.fail(w, err)
		return
	}
	doc := policy.AdminRoster{Type: policy.TypeAdminRoster, Version: 1, Admins: admins, RevokedSigners: []policy.RevokedSigner{}, IssuedAt: policy.NewTimestamp(s.now())}
	signers := admins
	if cur != nil {
		doc.Version = prev.Version + 1
		doc.PrevHash = prev.Hash
		signers = previous
		// Cumulative: the previous entries, plus every revoked key of an administrator in history (positions from the chains).
		revoked, err := revokedSignersOfDraft(ctx, q, prev.RevokedSigners)
		if err != nil {
			s.fail(w, err)
			return
		}
		doc.RevokedSigners = revoked
	}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	out := map[string]any{
		"version":   doc.Version,
		"prevHash":  doc.PrevHash,
		"payload":   policy.EncodeBase64URL(payload),
		"challenge": policy.HashBase64URL(payload),
		"admins":    admins,
		"signers":   signers,
		// The review shows these as the revoked keys (「已撤銷的金鑰」). The version must keep every one.
		"revokedSigners": doc.RevokedSigners,
	}
	// Every listed administrator of the new version, and every signer of the previous one, needs a chain proof in the
	// envelope (protocol v0.12.0: checkAdminsSignable, and signer attribution). The draft carries all of them.
	proofs, err := s.rosterProofs(ctx, q, append(slices.Clone(admins), signers...))
	if err != nil {
		s.fail(w, err)
		return
	}
	out["chains"] = proofs
	writeJSON(w, http.StatusOK, out)
}

// rosterProofs returns one chain proof per distinct user of users, each replayed from the user's stored chain. The
// chain must be rooted at the chainRootKeyId the roster names for that user. A roster envelope carries at most
// policy.MaxChainProofs proofs, so more distinct users than that cannot be signed and are refused.
func (s *Server) rosterProofs(ctx context.Context, q *db.Queries, users []policy.SignerChain) ([]policy.ChainProof, error) {
	seen := map[string]bool{}
	out := []policy.ChainProof{}
	for _, u := range users {
		if seen[u.UserID] {
			continue
		}
		seen[u.UserID] = true
		if len(seen) > policy.MaxChainProofs {
			return nil, unprocessable("roster_too_many_admins", fmt.Sprintf("a roster change may name at most %d administrators and signers, each with a chain proof", policy.MaxChainProofs))
		}
		id, err := uuid.Parse(u.UserID)
		if err != nil {
			return nil, internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, id)
		if err != nil {
			return nil, internalErr(err)
		}
		root, ok := chainRootKeyID(rows)
		if !ok || root != u.RootKeyID {
			return nil, unprocessable("roster_admin_unsignable", rosterAdminUnsignableMessage)
		}
		if len(rows) > policy.MaxChainLinks {
			return nil, unprocessable("chain_too_long", fmt.Sprintf("a device chain holds at most %d links; this one has %d", policy.MaxChainLinks, len(rows)))
		}
		links := make([]policy.Envelope, 0, len(rows))
		for _, k := range rows {
			env, err := policy.DecodeEnvelope(k.LinkEnvelope)
			if err != nil {
				return nil, internalErr(err)
			}
			links = append(links, env)
		}
		out = append(out, policy.ChainProof{Links: links})
	}
	return out, nil
}

// rosterHistory replays the stored roster from its pinned genesis: element n is version n+1. Revocations that name an
// earlier version are checked against that version's administrators (protocol v0.12.0 VerifyKeyRevocation).
func (s *Server) rosterHistory(ctx context.Context, q *db.Queries) ([]policy.RosterState, error) {
	rows, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		return nil, internalErr(err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	envs := make([]policy.Envelope, 0, len(rows))
	for _, row := range rows {
		env, err := policy.DecodeEnvelope(row.Envelope)
		if err != nil {
			return nil, internalErr(err)
		}
		envs = append(envs, env)
	}
	// The pin is the deployment's genesis, or else the first stored version, as adminroster.Trust takes it.
	pin := s.rosterGenesisPin()
	if pin == "" {
		pin = rows[0].Hash
	}
	history, err := s.policyVerifier().ResolveRosterHistory(pin, envs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", adminroster.ErrUnverified, err)
	}
	return history, nil
}

// rosterHistoryForRevocation is rosterHistory for a device-key revocation. A stored roster that does not verify leaves
// the history unknown: the revocation is then checked against the current roster only, so an administrator document
// that names an earlier version is refused (fail closed), while the user's own self-path revocation still applies.
func (s *Server) rosterHistoryForRevocation(ctx context.Context, q *db.Queries) ([]policy.RosterState, error) {
	history, err := s.rosterHistory(ctx, q)
	if errors.Is(err, adminroster.ErrUnverified) {
		s.log.Warn("admin roster does not verify; revocation checked against the current version only", "code", "admin_roster_unverified")
		return nil, nil
	}
	return history, err
}

// decodeStrictJSON decodes one JSON object and refuses unknown fields and trailing data.
func decodeStrictJSON(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// submitAdminRoster handles POST /admin-roster: verify the next version and store it (administrators only).
func (s *Server) submitAdminRoster(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	if err := s.requireRosterAdmin(ctx, q, p); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.checkRosterTrust(ctx, q); err != nil {
		s.fail(w, s.trustErr(err))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := decodeStrictJSON(raw, &body); err != nil || len(body.Envelope) == 0 {
		s.fail(w, badRequest("bad_request", "body must be {\"envelope\": ...}"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Envelope)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", "envelope: "+err.Error()))
		return
	}
	canonical, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	var version uint64
	var hash string
	var pending *rosterPendingError
	err = s.st.InTx(ctx, func(tx *db.Queries) error {
		v, h, err := s.acceptRoster(ctx, tx, p, env, canonical)
		version, hash = v, h
		// A version that waits for more signatures is stored as pending: the transaction commits (not rolled back).
		if errors.As(err, &pending) {
			return nil
		}
		return err
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	if pending != nil {
		writeJSON(w, http.StatusAccepted, map[string]any{"pending": pending.view})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"version": version, "hash": hash})
}

// acceptRoster verifies env as the next version and stores it. It runs inside q's transaction.
func (s *Server) acceptRoster(ctx context.Context, q *db.Queries, p principal, env policy.Envelope, canonical []byte) (uint64, string, error) {
	if len(env.Signatures) == 0 {
		return 0, "", unprocessable("no_signature", "envelope has no signatures")
	}
	sessions, err := s.checkSessionSignatures(ctx, q, p, env)
	if err != nil {
		return 0, "", err
	}
	// Serialized with device-key revocations: the version and the revocations it is verified against cannot change
	// before this transaction commits (PROTOCOL.md 3.5.6).
	if err := q.LockAdminRoster(ctx); err != nil {
		return 0, "", internalErr(err)
	}
	cur, err := latestRoster(ctx, q)
	if err != nil {
		return 0, "", err
	}
	var previous []policy.SignerChain
	if cur != nil {
		st, err := rosterStateOf(*cur)
		if err != nil {
			return 0, "", err
		}
		previous = st.Admins
	}
	v := s.policyVerifier()
	var next policy.RosterState
	cosigned := false
	if cur == nil {
		// The genesis is pinned to AdminRosterGenesis (M4). Until that is fixed, Connect takes the genesis it is given
		// (trust on first use); machines pin the hash in their release, and that pin is the trust anchor.
		hash, err := policy.RosterHash(env)
		if err != nil {
			return 0, "", unprocessable("document_invalid", err.Error())
		}
		pin := s.rosterGenesisPin()
		if pin == "" {
			pin = hash
		}
		next, err = v.AcceptGenesisRoster(env, pin)
		if err != nil {
			return 0, "", rejectRoster(nil, err)
		}
	} else {
		st, err := rosterStateOf(*cur)
		if err != nil {
			return 0, "", err
		}
		toAccept, cosign, err := s.rosterCosign(ctx, q, env)
		if err != nil {
			return 0, "", err
		}
		next, err = v.AcceptRoster(st, toAccept)
		if err != nil {
			if policy.CodeOf(err) == policy.CodeRosterThreshold {
				return 0, "", s.storePendingRoster(ctx, q, p, env, sessions, st, toAccept, cosign)
			}
			return 0, "", rejectRoster(cur, err)
		}
		cosigned = cosign
		if cosign {
			// The stored version is the merged envelope: every administrator's signature, not only the submitter's.
			canonical, err = toAccept.Canonical()
			if err != nil {
				return 0, "", internalErr(err)
			}
		}
	}
	// The 2-minute rule applies to the first signature of a version only; a co-signature names the same payload.
	if !cosigned {
		if err := s.checkIssuedAtRecent(next.IssuedAt.Time); err != nil {
			return 0, "", err
		}
	}
	if err := s.checkRosterSignatureIsCallers(ctx, q, p, env, sessions); err != nil {
		return 0, "", err
	}
	if err := checkRosterMembers(ctx, q, cur == nil, next.Admins, previous); err != nil {
		return 0, "", err
	}
	stored, err := q.InsertAdminRosterVersion(ctx, db.InsertAdminRosterVersionParams{
		Version: int64(next.Version), Hash: next.Hash, Envelope: canonical, //nolint:gosec // versions are small counters
		IssuedAt: pgtype.Timestamptz{Time: next.IssuedAt.Time, Valid: true}, SignerUserID: p.UserID,
	})
	if err != nil {
		if noRows(err) {
			// A concurrent submit stored the version first (or the same hash). The caller re-reads the roster.
			latest, lerr := latestRoster(ctx, q)
			if lerr != nil {
				return 0, "", lerr
			}
			return 0, "", rosterVersionConflict(latest, errors.New("concurrent update"))
		}
		return 0, "", internalErr(err)
	}
	// The stored chain, with this version, must still verify. Otherwise the transaction rolls back (fail closed).
	if err := s.trust.Check(ctx, q); err != nil {
		return 0, "", s.trustErr(err)
	}
	// The pending version (if any) is decided: accepted, or replaced by this one.
	if err := q.DeleteAdminRosterPending(ctx); err != nil {
		return 0, "", internalErr(err)
	}
	if err := s.audit(ctx, q, p.UserID, nil, "admin_roster.accepted", fmt.Sprintf("version %d", stored), map[string]any{
		"version": stored, "hash": next.Hash, "signer": p.UserID.String(),
		"added": symmetricAdded(previous, next.Admins), "removed": symmetricAdded(next.Admins, previous),
	}); err != nil {
		return 0, "", err
	}
	// hsulabd gets the full chain over the relay feed as well as from Portal, so a compromised Portal cannot freeze
	// roster updates (protocol v0.8.0 defines the control message). The item carries every version ascending.
	chain, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		return 0, "", internalErr(err)
	}
	envelopes := make([]json.RawMessage, 0, len(chain))
	for _, row := range chain {
		envelopes = append(envelopes, json.RawMessage(row.Envelope))
	}
	if _, err := store.AppendFeed(ctx, q, "admin_roster", nil, map[string]any{
		"version": stored, "envelopes": envelopes,
	}); err != nil {
		return 0, "", internalErr(err)
	}
	if err := s.recordSessionSigned(ctx, q, p, sessions, nil, true); err != nil {
		return 0, "", err
	}
	return next.Version, next.Hash, nil
}

// rosterGenesisPin is the genesis hash this deployment accepts: the compiled-in AdminRosterGenesis. The configured
// override is honored only in test builds (rosterGenesisOverrideAllowed); a release build refuses it (see New).
func (s *Server) rosterGenesisPin() string {
	if rosterGenesisOverrideAllowed && s.cfg.RosterGenesis != "" {
		return s.cfg.RosterGenesis
	}
	return adminroster.AdminRosterGenesis
}

// checkRosterSignatureIsCallers requires every signature of the version to come from the submitter's own keys: their
// Passkey chain or browser session keys. A version is one administrator's act (PROTOCOL.md 3.5.6).
func (s *Server) checkRosterSignatureIsCallers(ctx context.Context, q *db.Queries, p principal, env policy.Envelope, sessions sessionSigners) error {
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		return internalErr(err)
	}
	own := make([]string, 0, len(rows)+len(sessions.keys))
	for _, k := range rows {
		own = append(own, policy.KeyIDFor(k.PublicKey))
	}
	for _, k := range sessions.keys {
		own = append(own, k.KeyID)
	}
	for _, sig := range env.Signatures {
		if !slices.Contains(own, sig.KeyID) {
			return unprocessable("roster_signer_not_caller", "every signature must come from the submitting administrator's own keys")
		}
	}
	return nil
}

// symmetricAdded returns the userIds in b that are not in a, sorted (added when a is the previous set).
func symmetricAdded(a, b []policy.SignerChain) []string {
	out := []string{}
	for _, x := range b {
		if !slices.ContainsFunc(a, func(y policy.SignerChain) bool { return y.UserID == x.UserID }) {
			out = append(out, x.UserID)
		}
	}
	return out
}

// revokedSignersOfDraft returns the revokedSigners of the next version (adminroster.RevokedSignersFor), within the protocol's
// bound. The bound is checked on the draft, so an administrator is never asked to sign a version that cannot be accepted.
func revokedSignersOfDraft(ctx context.Context, q *db.Queries, prev []policy.RevokedSigner) ([]policy.RevokedSigner, error) {
	history, err := adminroster.AdminHistory(ctx, q)
	if err != nil {
		return nil, internalErr(err)
	}
	records, err := adminroster.LoadRevokedKeys(ctx, q)
	if err != nil {
		return nil, internalErr(err)
	}
	out := adminroster.RevokedSignersFor(prev, history, records)
	if len(out) > policy.MaxRevokedSigners {
		return nil, conflict("roster_revoked_signers_full", "the roster would list more revoked keys than the protocol allows")
	}
	return out, nil
}

// pendingRosterTTL is how long a version waits for its co-signatures.
const pendingRosterTTL = 7 * 24 * time.Hour

// rosterPendingError is a version that needs more signatures (RequiredRosterSigners). It is not a failure: the submit
// answers 202 with the pending view, and the stored pending version is committed.
type rosterPendingError struct {
	view map[string]any
}

func (e *rosterPendingError) Error() string { return "roster version waits for more signatures" }

// rosterCosign merges env into the pending version when it signs the same payload (a co-signature). It returns the envelope
// to verify and whether it is a co-signature. An expired pending version is dropped first; a different payload is a new
// draft that replaces it (on storage).
func (s *Server) rosterCosign(ctx context.Context, q *db.Queries, env policy.Envelope) (policy.Envelope, bool, error) {
	pend, err := q.GetAdminRosterPending(ctx)
	if noRows(err) {
		return env, false, nil
	}
	if err != nil {
		return policy.Envelope{}, false, internalErr(err)
	}
	if !pend.ExpiresAt.Time.After(s.now()) {
		if err := q.DeleteAdminRosterPending(ctx); err != nil {
			return policy.Envelope{}, false, internalErr(err)
		}
		return env, false, nil
	}
	pendEnv, err := policy.DecodeEnvelope(pend.Envelope)
	if err != nil {
		return policy.Envelope{}, false, internalErr(err)
	}
	if pendEnv.Payload != env.Payload {
		return env, false, nil
	}
	merged, err := pendEnv.Merge(env)
	if err != nil {
		return policy.Envelope{}, false, unprocessable("document_invalid", err.Error())
	}
	return merged, true, nil
}

// storePendingRoster stores a version that waits for its threshold, or stores a co-signature merged into it, and notifies the
// other administrators. A first signature must be fresh (the 2-minute rule); the caller must own every signature of env.
// The returned error is a *rosterPendingError; the caller commits the transaction.
func (s *Server) storePendingRoster(ctx context.Context, q *db.Queries, p principal, env policy.Envelope, sessions sessionSigners, st policy.RosterState, merged policy.Envelope, cosign bool) error {
	if err := s.checkRosterSignatureIsCallers(ctx, q, p, env, sessions); err != nil {
		return err
	}
	version := st.Version + 1
	if cosign {
		raw, err := merged.Canonical()
		if err != nil {
			return internalErr(err)
		}
		if err := q.UpdateAdminRosterPendingEnvelope(ctx, raw); err != nil {
			return internalErr(err)
		}
	} else {
		var doc policy.AdminRoster
		payload, err := policy.DecodeBase64URL(env.Payload)
		if err != nil {
			return unprocessable("document_invalid", err.Error())
		}
		if err := json.Unmarshal(payload, &doc); err != nil {
			return unprocessable("document_invalid", err.Error())
		}
		if err := s.checkIssuedAtRecent(doc.IssuedAt.Time); err != nil {
			return err
		}
		raw, err := env.Canonical()
		if err != nil {
			return internalErr(err)
		}
		// A new draft replaces the pending version (if any). Its administrators are told the change is pending.
		if err := q.UpsertAdminRosterPending(ctx, db.UpsertAdminRosterPendingParams{
			Version: int64(version), Envelope: raw, CreatedBy: p.UserID, ExpiresAt: pgtype.Timestamptz{Time: s.now().Add(pendingRosterTTL), Valid: true}, //nolint:gosec // versions are small counters
		}); err != nil {
			return internalErr(err)
		}
		if err := s.notifyRosterCosign(ctx, q, st.Admins, p.UserID, version, env.Payload); err != nil {
			return err
		}
	}
	view, err := s.pendingRosterView(ctx, q)
	if err != nil {
		return err
	}
	if err := s.audit(ctx, q, p.UserID, nil, "admin_roster.pending", fmt.Sprintf("version %d", version), map[string]any{
		"version": version, "cosign": cosign, "signers": len(view["signers"].([]string)),
	}); err != nil {
		return err
	}
	return &rosterPendingError{view: view}
}

// pendingRosterView is the pending version a co-signer signs: its payload, the document it states, the administrators who
// have signed so far, and how many are required. Nil when no version waits (or it expired).
func (s *Server) pendingRosterView(ctx context.Context, q *db.Queries) (map[string]any, error) {
	pend, err := q.GetAdminRosterPending(ctx)
	if noRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, internalErr(err)
	}
	if !pend.ExpiresAt.Time.After(s.now()) {
		return nil, nil
	}
	env, err := policy.DecodeEnvelope(pend.Envelope)
	if err != nil {
		return nil, internalErr(err)
	}
	st, err := s.currentRosterOrZero(ctx, q)
	if err != nil {
		return nil, err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return nil, internalErr(err)
	}
	byRoot := map[string]string{}
	for _, a := range st.Admins {
		byRoot[a.RootKeyID] = a.UserID
	}
	signers := []string{}
	for _, sig := range env.Signatures {
		if user, ok := byRoot[sig.KeyID]; ok && !slices.Contains(signers, user) {
			signers = append(signers, user)
		}
	}
	slices.Sort(signers)
	view := map[string]any{
		"version": pend.Version, "payload": env.Payload, "document": json.RawMessage(payload),
		"signers": signers, "required": policy.RequiredRosterSigners(st), "expiresAt": pend.ExpiresAt.Time,
	}
	// A co-signer signs the same envelope the submitter did, so the pending view carries the chain proofs of every listed
	// administrator of the pending version and of every signer of the current one (see draftAdminRoster).
	var doc policy.AdminRoster
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, internalErr(err)
	}
	proofs, err := s.rosterProofs(ctx, q, append(slices.Clone(doc.Admins), st.Admins...))
	if err != nil {
		return nil, err
	}
	view["chains"] = proofs
	return view, nil
}

// currentRosterOrZero is the verified-current state (the stored latest version), or the zero state before the genesis.
func (s *Server) currentRosterOrZero(ctx context.Context, q *db.Queries) (policy.RosterState, error) {
	cur, err := latestRoster(ctx, q)
	if err != nil {
		return policy.RosterState{}, err
	}
	if cur == nil {
		return policy.RosterState{}, nil
	}
	return rosterStateOf(*cur)
}

// notifyRosterCosign tells each other administrator of the current roster that a change waits for their signature. One line,
// one event per administrator per payload.
func (s *Server) notifyRosterCosign(ctx context.Context, q *db.Queries, admins []policy.SignerChain, submitter uuid.UUID, version uint64, payload string) error {
	sum := sha256.Sum256([]byte(payload))
	short := hex.EncodeToString(sum[:8])
	for _, a := range admins {
		if a.UserID == submitter.String() {
			continue
		}
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
			ID:        fmt.Sprintf("%s:%d:%s:%s", notifybridge.TopicAdminRosterCosign, version, short, a.UserID),
			Topic:     notifybridge.TopicAdminRosterCosign,
			Recipient: a.UserID,
			Data:      map[string]any{"version": version, "message": "名單變更待你確認"},
		}); err != nil {
			return internalErr(err)
		}
	}
	return nil
}
