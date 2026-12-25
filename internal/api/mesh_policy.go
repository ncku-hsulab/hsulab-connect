package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/chainentry"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func isMeshPolicy(e policy.Envelope) bool {
	var t struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(mustPayload(e), &t) == nil && t.Type == docs.PolicyType
}

// signedRules is the newest signed connection rules of a machine. All of it is empty before the first signature.
type signedRules struct {
	head     docs.Head
	policy   docs.Policy
	envelope policy.Envelope
}

func meshHead(ctx context.Context, q *db.Queries, id uuid.UUID) (signedRules, error) {
	changed, err := q.MeshScopeChanged(ctx, id)
	if err != nil {
		return signedRules{}, internalErr(err)
	}
	if changed {
		return signedRules{}, conflict("mesh_authority_changed", "enroll the machine again before joining Connect 2")
	}
	row, err := q.GetMeshHead(ctx, id)
	if noRows(err) {
		return signedRules{}, nil
	}
	if err != nil {
		return signedRules{}, internalErr(err)
	}
	env, err := policy.DecodeEnvelope(row.Envelope)
	if err != nil {
		return signedRules{}, internalErr(err)
	}
	var doc docs.Policy
	if err = json.Unmarshal(mustPayload(env), &doc); err != nil {
		return signedRules{}, internalErr(err)
	}
	return signedRules{head: docs.Head{Version: doc.Version, Hash: row.HeadHash}, policy: doc, envelope: env}, nil
}

// meshSignerOf is the administrator's key that signed env, as Portal must be shown it.
func meshSignerOf(ctx context.Context, q *db.Queries, admin uuid.UUID, env policy.Envelope) (meshsigner.Signer, error) {
	chain, err := q.ListDeviceKeysForUser(ctx, admin)
	if err != nil {
		return meshsigner.Signer{}, internalErr(err)
	}
	signer, err := meshsigner.SignerOf(chain, env)
	if errors.Is(err, meshsigner.ErrNotSigner) {
		return meshsigner.Signer{}, forbidden("not_a_signer")
	}
	if err != nil {
		return meshsigner.Signer{}, internalErr(err)
	}
	return signer, nil
}

// needsNewSignature reports whether the key that signed the newest rules of a personal machine is revoked or is a removed
// Passkey (PROTOCOL.md 12.35, rule 7). What a removed Passkey signed still stands for the owner's own machines
// (devicechain.LiveSigner), but Portal vouches for it to nobody else. Portal's receipt vouches for a lab machine's rules.
func needsNewSignature(ctx context.Context, q *db.Queries, m db.Machine, signed signedRules) (bool, error) {
	if m.Kind == kindLab || signed.head.Version == 0 {
		return false, nil
	}
	keys, err := q.ListDeviceKeysForUser(ctx, m.OwnerUserID)
	if err != nil {
		return false, internalErr(err)
	}
	key, live := devicechain.LiveSignerOf(keys, signed.envelope)
	if !live || key.Kind != "PASSKEY" {
		return !live, nil
	}
	registered, err := passkeyRegistered(ctx, q, m.OwnerUserID, key.PublicKey)
	return !registered, err
}

// meshConnections lists the owner's personal machines whose newest rules one of keys signed. Revoking keys closes them
// until another key signs the rules.
func meshConnections(ctx context.Context, q *db.Queries, owner uuid.UUID, keys []db.UserDeviceKey) ([]map[string]any, error) {
	heads, err := q.ListMeshHeadsForOwner(ctx, owner)
	if err != nil {
		return nil, internalErr(err)
	}
	closing := map[string]bool{}
	for _, k := range keys {
		closing[policy.KeyIDFor(k.PublicKey)] = true
	}
	out := []map[string]any{}
	for _, head := range heads {
		env, err := policy.DecodeEnvelope(head.Envelope)
		if err != nil {
			continue // Rules that cannot be read must not stop a revocation.
		}
		if slices.ContainsFunc(env.Signatures, func(sig policy.Signature) bool { return closing[sig.KeyID] }) {
			out = append(out, map[string]any{"machineId": head.ID.String(), "name": head.Name})
		}
	}
	return out, nil
}

// meshEnrollment is what the owner signs: who the machine is, never its
// address. The server leases the address and the machine signs it itself.
func meshEnrollment(m db.Machine) docs.Enrollment {
	return docs.Enrollment{KeyID: policy.KeyIDFor(m.PublicKey), Owner: m.OwnerUserID.String(), Name: m.Name, Kind: m.Kind}
}

func meshAddress(ctx context.Context, q *db.Queries, id uuid.UUID) (string, error) {
	n, err := q.GetMeshHost(ctx, uuid.NullUUID{UUID: id, Valid: true})
	if err != nil {
		return "", internalErr(err)
	}
	lease, err := ipam.FromHost(n)
	if err != nil {
		return "", internalErr(err)
	}
	return lease.IPv4.String(), nil
}

// sameEnrollment ignores the address that documents signed by earlier releases still name.
func sameEnrollment(signed, current docs.Enrollment) bool {
	signed.LeasedAddress = netip.Addr{}
	return signed == current
}

// rulesDraft is the next version of a machine's connection rules, for a person to review and sign.
type rulesDraft struct {
	policy docs.Policy
	// needsReview is enrollmentChanged in the API: a person must see the complete rules and sign them, even with
	// unchanged grants.
	needsReview bool
	// signerRevoked means that a key that may sign now has to sign the rules again (needsNewSignature).
	signerRevoked bool
}

func (s *Server) meshDraft(ctx context.Context, q *db.Queries, a access, old policy.MachinePolicy) (rulesDraft, error) {
	signed, err := meshHead(ctx, q, a.machine.ID)
	if err != nil {
		return rulesDraft{}, err
	}
	signerRevoked, err := needsNewSignature(ctx, q, a.machine, signed)
	if err != nil {
		return rulesDraft{}, err
	}
	head, doc := signed.head, signed.policy
	b := meshEnrollment(a.machine)
	// The signed rules may name an enrollment that is no longer current, for example another owner.
	enrollmentChanged := head.Version != 0 && (doc.Enrollment == nil || !sameEnrollment(*doc.Enrollment, b))
	// Rules by a revoked or removed key may hold what a stolen key added, so they need the same review. Released clients
	// know only enrollmentChanged as "show a person everything" (PROTOCOL.md 12.35, rule 7).
	draft := rulesDraft{needsReview: enrollmentChanged || signerRevoked, signerRevoked: signerRevoked}
	doc.Enrollment = &b
	// The signer supplies fresh randomness after reviewing this draft.
	doc.Salt = ""
	doc.Type, doc.Machine, doc.Version, doc.PrevHash = docs.PolicyType, a.machine.ID.String(), head.Version+1, head.Hash
	now := s.now().UTC().Truncate(time.Second)
	revoked, err := s.endedGrantIDs(ctx, q, a.machine.ID, a.grants)
	if err != nil {
		return rulesDraft{}, err
	}
	edge := meshEdgeScope(old, revoked, now)
	if head.Version != 0 {
		// A later draft may shrink a previously signed ingress. Never
		// restore one the signer removed or add new ports automatically.
		doc.Grants = a.removed.foldMesh(edge.nextDraft(doc.Grants, revoked), a.machine.OwnerUserID.String(), a.grants)
		draft.policy = doc
		return draft, nil
	}
	doc.Grants = []docs.Grant{}
	if b.Kind == "PERSONAL" {
		doc.Grants = append(doc.Grants, docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "owner-machines"}, docs.Ports{}, now))
	}
	doc.Grants = append(doc.Grants, edge.draft(now)...)
	for _, g := range old.Grants {
		if _, bad := revoked[g.ID]; bad || !policy.GrantActive(g.ExpiresAt, now) {
			continue
		}
		next, e := docs.DraftGrant(g, old.Services, g.SSHAccounts, now)
		if e != nil {
			return rulesDraft{}, conflict("mesh_review_required", "review SSH accounts and services before migrating")
		}
		doc.Grants = append(doc.Grants, next)
	}
	draft.policy = doc
	return draft, nil
}

// meshEdges is the upper bound for migration, computed from the reduced
// legacy policy. A route or an SSH login still needs its own authorization.
type meshEdges struct {
	http     []docs.Range
	accounts []string
}

func meshEdgeScope(old policy.MachinePolicy, revoked map[string]struct{}, now time.Time) meshEdges {
	var e meshEdges
	for _, svc := range old.Services {
		if !svc.PublicRoute || svc.Protocol != "HTTP" || svc.Port <= 0 || svc.Port > math.MaxUint16 || svc.Port == clientstream.SSHPort {
			continue
		}
		port := uint16(svc.Port)
		r := docs.Range{Proto: "TCP", From: port, To: port}
		if !slices.Contains(e.http, r) {
			e.http = append(e.http, r)
		}
	}
	if !old.SSH.Enabled || !old.SSH.PortalCert {
		return e
	}
	// Mirror the daemon's principals index. Never infer same-name accounts,
	// convert role memberships into logins, or reuse a device-bound grant.
	e.accounts = slices.Clone(old.AdminsAllowed.SSHAccounts)
	for _, signer := range old.Signers {
		if signer.UserID == old.OwnerUserID && signer.RootKeyID != "" {
			e.accounts = append(e.accounts, policy.MappedSSHAccounts(old, signer.UserID, signer.RootKeyID)...)
		}
	}
	for _, g := range old.Grants {
		if _, bad := revoked[g.ID]; bad || !policy.GrantActive(g.ExpiresAt, now) || g.DeviceKey != "" ||
			g.Grantee.Type != "user" || g.Grantee.ChainRootKeyID == "" || !slices.Contains(g.Permissions, policy.PermSSH) {
			continue
		}
		for _, account := range policy.MappedSSHAccounts(old, g.Grantee.ID, g.Grantee.ChainRootKeyID) {
			if slices.Contains(g.SSHAccounts, account) {
				e.accounts = append(e.accounts, account)
			}
		}
	}
	e.accounts = dedupe(slices.DeleteFunc(e.accounts, func(a string) bool { return !policy.ValidAccount(a) }))
	return e
}

var terminalPort = docs.Range{Proto: "TCP", From: clientstream.SSHPort, To: clientstream.SSHPort}

func (e meshEdges) draft(now time.Time) []docs.Grant {
	var grants []docs.Grant
	if len(e.http) > 0 {
		grants = append(grants, docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "gateway"}, docs.Ports{Ranges: slices.Clone(e.http)}, now))
	}
	if len(e.accounts) > 0 {
		g := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "web-terminal"}, docs.Ports{Ranges: []docs.Range{terminalPort}}, now)
		g.SSHAccounts = slices.Clone(e.accounts)
		grants = append(grants, g)
	}
	return grants
}

// Migrated shares keep their original grant IDs. An ended ID cannot be
// signed again, even when the signer only edits an unrelated rule.
func (e meshEdges) nextDraft(grants []docs.Grant, revoked map[string]struct{}) []docs.Grant {
	return slices.DeleteFunc(e.narrow(grants), func(g docs.Grant) bool {
		_, removed := revoked[g.ID]
		return removed
	})
}

func (e meshEdges) narrow(grants []docs.Grant) []docs.Grant {
	out := make([]docs.Grant, 0, len(grants))
	for _, g := range grants {
		switch g.Grantee.Type {
		case "gateway":
			g.Ports.Ranges = slices.DeleteFunc(slices.Clone(g.Ports.Ranges), func(r docs.Range) bool { return !slices.Contains(e.http, r) })
			if g.Ports.All || len(g.Ports.Ranges) == 0 || len(g.SSHAccounts) != 0 {
				continue
			}
		case "web-terminal":
			g.SSHAccounts = slices.DeleteFunc(slices.Clone(g.SSHAccounts), func(a string) bool { return !slices.Contains(e.accounts, a) })
			if g.Ports.All || len(g.Ports.Ranges) != 1 || g.Ports.Ranges[0] != terminalPort || len(g.SSHAccounts) == 0 {
				continue
			}
		}
		out = append(out, g)
	}
	return out
}

func (e meshEdges) valid(grants []docs.Grant) bool {
	seen := map[string]bool{}
	for _, g := range grants {
		kind := g.Grantee.Type
		if kind != "gateway" && kind != "web-terminal" {
			continue
		}
		if seen[kind] || g.DeviceKey != "" || g.Grantee != (docs.Grantee{Type: kind}) {
			return false
		}
		seen[kind] = true
		narrowed := e.narrow([]docs.Grant{g})
		if len(narrowed) == 0 || len(narrowed[0].Ports.Ranges) != len(g.Ports.Ranges) || len(narrowed[0].SSHAccounts) != len(g.SSHAccounts) {
			return false
		}
	}
	return true
}

// A LAB policy belongs to the lab. Its next signer comes from the live
// directory, never the historical list embedded in the legacy policy.
func (s *Server) meshAdmin(ctx context.Context, q *db.Queries, p principal) (policy.SignerChain, error) {
	pins, err := s.trustedPins(ctx, q)
	if err != nil {
		return policy.SignerChain{}, err
	}
	for _, pin := range pins {
		if p.Admin && pin.UserID == p.UserID.String() {
			return pin, nil
		}
	}
	return policy.SignerChain{}, forbidden("not_a_signer")
}

func (s *Server) uploadMeshPolicy(w http.ResponseWriter, r *http.Request, p principal, id uuid.UUID, env policy.Envelope) {
	ctx := r.Context()
	var next docs.Head
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		if err := lockOwnChain(ctx, q, p); err != nil {
			return err
		}
		if _, err := q.LockMachine(ctx, id); err != nil {
			return internalErr(err)
		}
		m, err := q.GetMachine(ctx, id)
		if err != nil {
			return internalErr(err)
		}
		grants, err := q.ListGrantsForMachine(ctx, id)
		if err != nil {
			return internalErr(err)
		}
		if m.DisabledAt.Valid || !decideAccess(p, m, grants, nil, s.now()).canApproveRequests() {
			return forbidden("not_a_signer")
		}
		st, legacy, err := s.currentState(ctx, q, m, grants)
		if err != nil {
			return err
		}
		var pins []policy.SignerChain
		if m.Kind == kindLab {
			pin, e := s.meshAdmin(ctx, q, p)
			if e != nil {
				return e
			}
			pins = []policy.SignerChain{pin}
		} else {
			for _, pin := range st.Signers {
				if pin.UserID == m.OwnerUserID.String() {
					pins = append(pins, pin)
				}
			}
		}
		if len(pins) == 0 {
			return forbidden("not_a_signer")
		}
		revoked, err := revokedSignerKeys(ctx, q, pins)
		if err != nil {
			return err
		}
		signed, err := meshHead(ctx, q, id)
		if err != nil {
			return err
		}
		head := signed.head
		var proposal docs.Policy
		if json.Unmarshal(mustPayload(env), &proposal) != nil || proposal.Salt == "" {
			return unprocessable("mesh_policy_invalid", "invalid mesh document")
		}
		if proposal.Version != head.Version+1 || proposal.PrevHash != head.Hash {
			return conflict("mesh_head_changed", "refresh the mesh draft")
		}
		v, err := docs.VerifyPolicy(env, identity.Authority{Verifier: s.policyVerifier(), Chains: pins, Revoked: revoked}, id.String(), head)
		if err != nil {
			return unprocessable("mesh_policy_invalid", "invalid signed mesh policy")
		}
		if _, err := requireNewSignature(ctx, q, p.UserID, env, forbidden("not_a_signer")); err != nil {
			return err
		}
		// New documents never name an address, not even the current one.
		b := meshEnrollment(m)
		if v.Enrollment() != b {
			return unprocessable("mesh_enrollment_mismatch", "review machine identity")
		}
		proposed := v.Grants()
		if slices.ContainsFunc(proposed, func(g docs.Grant) bool { return g.Grantee.Type == "gateway" || g.Grantee.Type == "web-terminal" }) {
			if _, err := foldReductions(ctx, q, id, &legacy); err != nil {
				return err
			}
			if !meshEdgeScope(legacy, st.Revoked, s.now()).valid(proposed) {
				return unprocessable("mesh_policy_invalid", "review gateway ports and web terminal accounts")
			}
		}
		prior := map[string]time.Time{}
		for _, g := range signed.policy.Grants {
			prior[g.ID] = g.StartsAt.Time
		}
		for _, g := range proposed {
			if _, bad := st.Revoked[g.ID]; bad {
				return unprocessable("grant_revoked", "create a new grant")
			}
			if old, ok := prior[g.ID]; ok && !old.Equal(g.StartsAt.Time) {
				return unprocessable("grant_start_changed", "create a new grant")
			}
			switch g.Grantee.Type {
			case "owner-machines":
				if b.Kind != "PERSONAL" || g.IdleExpiry != 0 || g.ExpiresAt != nil {
					return unprocessable("mesh_owner_invalid", "invalid personal machine grant")
				}
			case "user", "role", "group":
				// A role grant may be signed without an idle expiry, to share a machine with everyone once.
				if g.IdleExpiry != 30 && (g.Grantee.Type != "role" || g.IdleExpiry != 0) {
					return unprocessable("mesh_idle_invalid", "idle expiry must be 30 days, or none for a role")
				}
				if err := checkGranteeRoot(ctx, q, policy.Grantee{ID: g.Grantee.ID, Type: g.Grantee.Type, ChainRootKeyID: g.Grantee.ChainRootKeyID}); err != nil {
					return err
				}
			}
		}
		canonical, err := chainentry.FlattenProofs(env).Canonical()
		if err != nil {
			return internalErr(err)
		}
		next = v.Head()
		if next.Version > math.MaxInt64 {
			return unprocessable("mesh_version_invalid", "invalid version")
		}
		if err = q.InsertMeshPolicy(ctx, db.InsertMeshPolicyParams{MachineID: id, Version: int64(next.Version), HeadHash: next.Hash, Envelope: canonical, UploadedByUserID: p.UserID}); err != nil {
			return internalErr(err)
		}
		if err := projectMeshGrants(ctx, q, id, int64(next.Version), proposed); err != nil {
			return err
		}
		if err := s.audit(ctx, q, p.UserID, &id, "mesh_policy_signed", id.String(), map[string]any{"version": next.Version}); err != nil {
			return err
		}
		if m.Kind == kindLab {
			signer, err := meshSignerOf(ctx, q, p.UserID, env)
			if err != nil {
				return err
			}
			if err := s.meshSigner.ApproveLab(ctx, signer, env, proposal); err != nil {
				return &problemError{status: http.StatusServiceUnavailable, code: "mesh_approval_unavailable", title: "Portal could not confirm the lab policy"}
			}
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"machineId": id.String(), "version": next.Version, "headHash": next.Hash})
}

// The lookup index and signed head must become visible in the same transaction.
func projectMeshGrants(ctx context.Context, q *db.Queries, id uuid.UUID, version int64, grants []docs.Grant) error {
	for _, g := range grants {
		if g.Grantee.Type != "user" && g.Grantee.Type != "role" {
			continue
		}
		gid, err := uuid.Parse(g.ID)
		if err != nil || gid == uuid.Nil || gid.String() != g.ID {
			return unprocessable("mesh_policy_invalid", "invalid grant id")
		}
		principal, err := uuid.Parse(g.Grantee.ID)
		if err != nil || principal == uuid.Nil || principal.String() != g.Grantee.ID {
			return unprocessable("mesh_policy_invalid", "invalid grantee id")
		}
		row := db.ProjectMeshGrantParams{MachineID: id, Version: version, GrantID: gid}
		if g.Grantee.Type == "user" {
			row.GranteeUserID = uuid.NullUUID{UUID: principal, Valid: true}
		} else {
			row.GranteeRoleID = uuid.NullUUID{UUID: principal, Valid: true}
		}
		n, err := q.ProjectMeshGrant(ctx, row)
		if err != nil {
			return internalErr(err)
		}
		if n != 1 {
			return unprocessable("grant_revoked", "create a new grant")
		}
	}
	return nil
}
