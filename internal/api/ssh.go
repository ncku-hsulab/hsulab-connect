package api

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// sshLogin is what a caller may log in as on one machine.
type sshLogin struct {
	// Accounts are the certificate principals.
	Accounts []string
	// GrantID is the grant the accounts come through, or "owner".
	GrantID string
	// SameName is true when the account map does not name the caller and Accounts is the same-name default.
	SameName bool
}

// principalsFor computes the local accounts a caller may log in as: the accountMap of the signed
// policy for the caller (user or role), intersected with the grant's sshAccounts when the grant
// names any. The owner has no grant and uses the accountMap alone. When the accountMap names the
// caller nowhere, the same-name default stands in for it (policy.DefaultSSHAccount, PROTOCOL.md 12.5);
// an explicit entry replaces the default. The default is not a widening: a grant that names accounts
// still narrows it, and the machine refuses system accounts in its principals index.
func principalsFor(p principal, doc policy.MachinePolicy, grants []db.MachineGrant, owner bool, now time.Time) sshLogin {
	return loginFor(p, doc, grants, owner, now, true)
}

// mappedPrincipals is principalsFor without the same-name default. Shared-server account creation uses
// it: the default only lets a person into an account that already exists, never creates one.
func mappedPrincipals(p principal, doc policy.MachinePolicy, grants []db.MachineGrant, owner bool, now time.Time) sshLogin {
	return loginFor(p, doc, grants, owner, now, false)
}

func loginFor(p principal, doc policy.MachinePolicy, grants []db.MachineGrant, owner bool, now time.Time, sameName bool) sshLogin {
	out := sshLogin{GrantID: "owner"}
	var allowed []string
	named := false
	for _, entry := range doc.SSH.AccountMap {
		match := (entry.Grantee.Type == "user" && entry.Grantee.ID == p.UserID.String())
		for _, r := range p.RoleIDs {
			if entry.Grantee.Type == "role" && entry.Grantee.ID == r.String() {
				match = true
			}
		}
		if match {
			named = true
			allowed = append(allowed, entry.Accounts...)
		}
	}
	if !named && sameName {
		if account, ok := policy.DefaultSSHAccount(p.Username); ok {
			allowed = []string{account}
			out.SameName = true
		}
	}
	if owner {
		out.Accounts = dedupe(allowed)
		return out
	}
	var granted []string
	for _, g := range grants {
		if !granteeMatches(p, g) || !grantActive(g, now) || !slices.Contains(g.Permissions, permSSH) {
			continue
		}
		out.GrantID = g.ID.String()
		granted = append(granted, g.SshAccounts...)
	}
	if len(granted) == 0 {
		out.Accounts = dedupe(allowed)
		return out
	}
	for _, a := range allowed {
		if slices.Contains(granted, a) {
			out.Accounts = append(out.Accounts, a)
		}
	}
	out.Accounts = dedupe(out.Accounts)
	if len(out.Accounts) == 0 {
		out.SameName = false
	}
	return out
}

func dedupe(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// createSSHCertificate handles POST /ssh/certificates: an 8 hour user certificate whose principals
// come from the signed policy and the caller's grant. Administrators get nothing without a grant, except
// on a lab machine, where they get the policy's adminsAllowed.sshAccounts under the "admin" pseudo-grant.
func (s *Server) createSSHCertificate(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		MachineID   string `json:"machineId"`
		PublicKey   string `json:"publicKey"`
		DeviceKeyID string `json:"deviceKeyId"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	machineID, err := uuid.Parse(body.MachineID)
	if err != nil {
		s.fail(w, notFound())
		return
	}
	if s.ssh == nil {
		s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "ssh_unavailable", title: "SSH CA unavailable"})
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		if noRows(err) {
			s.fail(w, notFound())
			return
		}
		s.fail(w, internalErr(err))
		return
	}
	grants, err := q.ListGrantsForMachine(ctx, m.ID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	a := decideAccess(p, m, grants, s.now())
	if !a.owner && !a.hasPerm(permSSH) && !a.labAdmin() {
		s.fail(w, forbidden("ssh_not_granted"))
		return
	}
	_, doc, err := s.currentState(ctx, q, m, grants)
	if err != nil {
		s.fail(w, err)
		return
	}
	// "Not offered" is a state, not a signing request: it is answered before the rate limit, so that
	// a client asking on every ssh call (ssh cert --ensure) never uses up its certificate quota.
	if !doc.SSH.PortalCert || !doc.SSH.Enabled {
		s.fail(w, conflict("portal_cert_not_offered", "Portal-certificate login is not offered on this machine"))
		return
	}
	login := principalsFor(p, doc, grants, a.owner, s.now())
	if admin, ok := adminLogin(a, doc); ok {
		login = admin
	} else if !a.owner && !a.hasPerm(permSSH) {
		s.fail(w, forbidden("ssh_not_granted"))
		return
	}
	accounts, grantID := login.Accounts, login.GrantID
	if len(accounts) == 0 {
		s.fail(w, unprocessable("no_principals", "no local account is allowed for this caller"))
		return
	}
	if err := s.rateLimited("ssh:"+p.UserID.String(), 20, time.Hour); err != nil {
		s.fail(w, err)
		return
	}
	deviceKey := "none"
	if body.DeviceKeyID != "" {
		dk, err := uuid.Parse(body.DeviceKeyID)
		if err != nil {
			s.fail(w, unprocessable("device_key_unknown", "deviceKeyId must be a UUID"))
			return
		}
		key, err := q.GetDeviceKey(ctx, dk)
		if err != nil || key.UserID != p.UserID || key.RevokedAt.Valid {
			s.fail(w, unprocessable("device_key_unknown", "deviceKeyId is not an active key of the caller"))
			return
		}
		deviceKey = dk.String()
	}
	keyID := fmt.Sprintf("%s:%s:%s", p.UserID, grantID, deviceKey)
	res, err := s.ssh.Sign(ctx, sshca.Request{PublicKey: body.PublicKey, KeyID: keyID, Principals: accounts})
	if err != nil {
		s.fail(w, unprocessable("public_key", err.Error()))
		return
	}
	if err := s.audit(ctx, q, p.UserID, &m.ID, "ssh.certificate", grantID, map[string]any{"principals": accounts}); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": res.Certificate,
		"principals":  accounts,
		"validBefore": res.ValidBefore,
		"keyId":       keyID,
	})
}

// getSSHCAPublicKey handles GET /ssh/ca.pub (public, no token).
func (s *Server) getSSHCAPublicKey(w http.ResponseWriter, r *http.Request) {
	if s.ssh == nil {
		s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "ssh_unavailable", title: "SSH CA unavailable"})
		return
	}
	line, err := s.ssh.CAPublicKey(r.Context())
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(line + "\n"))
}
