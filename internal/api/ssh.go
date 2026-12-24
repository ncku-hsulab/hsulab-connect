package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/grants"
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
	// Source is owner, grant or admin (loginSources).
	Source string
	// via are the active SSH grants behind Accounts. Empty for the owner and administrators.
	via []db.MachineGrant
}

// grantFor names the grant that opens account from device (uuid.Nil when not known). The machine checks that one grant's
// device and accounts, so the choice matters when a person holds several.
func (l sshLogin) grantFor(account string, device uuid.UUID) string {
	id, _ := l.grantAndEnd(account, device)
	return id
}

// grantAndEnd is grantFor with the grant's end (zero: none).
func (l sshLogin) grantAndEnd(account string, device uuid.UUID) (string, time.Time) {
	if g, ok := grants.Preferred(l.via, device, account); ok {
		return g.ID.String(), g.ExpiresAt.Time
	}
	return l.GrantID, time.Time{}
}

// principalsFor computes the local accounts a caller may log in as: the accountMap of the signed
// policy for the caller (user or role), intersected with the grant's sshAccounts when the grant
// names any. The owner has no grant and uses the accountMap alone. When the accountMap names the
// caller nowhere, the same-name default stands in for it (policy.DefaultSSHAccount, PROTOCOL.md 12.5);
// an explicit entry replaces the default. The default is not a widening: a grant that names accounts
// still narrows it, and the machine refuses system accounts in its principals index.
func principalsFor(p principal, doc policy.MachinePolicy, held []db.MachineGrant, owner bool, now time.Time) sshLogin {
	return loginFor(p, doc, held, owner, now, true)
}

// mappedPrincipals is principalsFor without the same-name default. Shared-server account creation uses
// it: the default only lets a person into an account that already exists, never creates one.
func mappedPrincipals(p principal, doc policy.MachinePolicy, held []db.MachineGrant, owner bool, now time.Time) sshLogin {
	return loginFor(p, doc, held, owner, now, false)
}

func loginFor(p principal, doc policy.MachinePolicy, held []db.MachineGrant, owner bool, now time.Time, sameName bool) sshLogin {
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
	narrowed := true
	for _, g := range held {
		if !granteeMatches(p, g) || !grantActive(g, now) || !slices.Contains(g.Permissions, permSSH) {
			continue
		}
		out.via = append(out.via, g)
		granted = append(granted, g.SshAccounts...)
		// A grant that names no accounts allows every mapped one, whatever another grant names.
		narrowed = narrowed && len(g.SshAccounts) > 0
	}
	out.GrantID = out.grantFor("", uuid.Nil)
	if !narrowed || len(granted) == 0 {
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

// SSHCertificatesPerHour bounds certificate signings per user. Normal and scripted use (ssh in a loop, many machines,
// VS Code reconnects, debugging) must never reach it (owner rule 2026-12-08: only sign-in, mail and push are strict);
// it only stops a runaway client from signing without end.
const SSHCertificatesPerHour = 600

// createSSHCertificate handles POST /ssh/certificates: a one-hour user certificate whose principals come from the
// signed policy and one source of the caller's access (loginSources). Administrators get the policy's
// adminsAllowed.sshAccounts under the "admin" pseudo-grant on any machine whose signers allowed it (PROTOCOL.md 12.28).
// The certificate carries the one account the request names, from the first source that allows it.
func (s *Server) createSSHCertificate(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		MachineID   string `json:"machineId"`
		PublicKey   string `json:"publicKey"`
		DeviceKeyID string `json:"deviceKeyId"`
		Account     string `json:"account"`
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
	if body.Account == "" {
		s.fail(w, badRequest("account_required", "name the one local account the certificate is for"))
		return
	}
	if s.ssh == nil {
		s.fail(w, &problemError{status: http.StatusServiceUnavailable, code: "ssh_unavailable", title: "SSH CA unavailable"})
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	m, login, err := s.sshLoginFor(ctx, q, p, machineID, body.Account)
	if err != nil {
		s.fail(w, err)
		return
	}
	accounts := login.Accounts
	if err := s.rateLimited("ssh:"+p.UserID.String(), SSHCertificatesPerHour, time.Hour); err != nil {
		s.fail(w, err)
		return
	}
	// Every certificate is bound to the device key that requests it: hsulabd accepts a login only through a tunnel
	// that this device key opened (PROTOCOL.md 12.22).
	if body.DeviceKeyID == "" {
		s.fail(w, unprocessable("device_key_required", "deviceKeyId is required"))
		return
	}
	var signing sshca.Request
	signing.PublicKey, signing.Principals = body.PublicKey, accounts
	dk, err := s.certificateDeviceKey(ctx, q, p, m.ID, body.DeviceKeyID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if dk.terminal {
		// A terminal key's certificate ends with the key and only works through loopback, where hsulabd dials
		// sshd (PROTOCOL.md 12.8). The key ID is the sha256 key ID, so revoking the key revokes the certificate.
		signing.ValidUntil = dk.expiresAt
		signing.SourceAddress = terminalSourceAddress
	}
	grantID, grantEnd := login.grantAndEnd(body.Account, dk.id)
	// The machine refuses the certificate once its grant ends. Ending with it makes the client ask for a new one, which
	// names the extension (PROTOCOL.md 12.29).
	if !grantEnd.IsZero() && (signing.ValidUntil.IsZero() || grantEnd.Before(signing.ValidUntil)) {
		signing.ValidUntil = grantEnd
	}
	keyID := fmt.Sprintf("%s:%s:%s", p.UserID, grantID, dk.keyID)
	signing.KeyID = keyID
	res, err := s.ssh.Sign(ctx, signing)
	if err != nil {
		s.fail(w, unprocessable("public_key", err.Error()))
		return
	}
	if err := s.audit(ctx, q, p.UserID, &m.ID, "ssh.certificate", grantID, map[string]any{"principals": accounts, "source": login.Source}); err != nil {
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

// sshLoginFor decides what the caller may log in as on machineID with a Portal certificate: the owner's, a grant's,
// or the administrators' accounts (loginSources). account names the one account the certificate is for; empty (POST
// /terminal-keys) only asks whether the caller may log in at all (defaultLogin). POST /ssh/certificates and POST
// /terminal-keys share it, so a browser terminal never reaches a machine the CLI could not.
func (s *Server) sshLoginFor(ctx context.Context, q *db.Queries, p principal, machineID uuid.UUID, account string) (db.Machine, sshLogin, error) {
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		if noRows(err) {
			return db.Machine{}, sshLogin{}, notFound()
		}
		return db.Machine{}, sshLogin{}, internalErr(err)
	}
	grants, err := q.ListGrantsForMachine(ctx, m.ID)
	if err != nil {
		return db.Machine{}, sshLogin{}, internalErr(err)
	}
	removed, err := activeRemovedAccounts(ctx, q, m.ID)
	if err != nil {
		return db.Machine{}, sshLogin{}, err
	}
	a := decideAccess(p, m, grants, removed, s.now())
	if !a.owner && !a.hasPerm(permSSH) && !a.admin {
		return db.Machine{}, sshLogin{}, forbidden("ssh_not_granted")
	}
	_, doc, err := s.currentState(ctx, q, m, grants)
	if err != nil {
		return db.Machine{}, sshLogin{}, err
	}
	// "Not offered" is a state, not a signing request: it is answered before any rate limit, so that
	// a client asking on every ssh call (hsulab connect ssh cert --ensure) never uses up its certificate quota.
	if !doc.SSH.PortalCert || !doc.SSH.Enabled {
		return db.Machine{}, sshLogin{}, conflict("portal_cert_not_offered", "Portal-certificate login is not offered on this machine")
	}
	sources := loginSources(a, doc, s.now())
	if len(sources) == 0 {
		return db.Machine{}, sshLogin{}, forbidden("ssh_not_granted")
	}
	if account != "" {
		login, ok := loginForAccount(sources, account)
		if !ok {
			return db.Machine{}, sshLogin{}, forbidden("ssh_account_not_granted")
		}
		return m, login, nil
	}
	login := defaultLogin(a, sources)
	if len(login.Accounts) == 0 {
		return db.Machine{}, sshLogin{}, unprocessable("no_principals", "no local account is allowed for this caller")
	}
	return m, login, nil
}

// Sources of an SSH login (PROTOCOL.md 12.28). Every login comes from exactly one: the machine's owner, the caller's
// own user or role grants, or the administrators' adminsAllowed. A certificate names its source in its key ID
// (owner, the grant ID, or admin), and hsulabd accepts it only through a tunnel opened for that same source, so taking
// one source away never ends a login that came through another.
const (
	sourceOwner = "owner"
	sourceGrant = "grant"
	sourceAdmin = "admin"
)

// loginSources lists the caller's sources on a machine with their accounts, in order of precedence: owner, grant,
// admin. The owner's own machine lists only the owner. An administrator gets the admin source only when the signed
// policy lets administrators log in (adminLogin): a role in Portal alone opens nothing. An account taken from the caller
// is in none of them, whatever source allows it, as hsulabd decides (PROTOCOL.md 12.31). One taken from a role is gone
// from what the role gives.
func loginSources(a access, doc policy.MachinePolicy, now time.Time) []sshLogin {
	doc.SSH.AccountMap = a.removed.mapped(doc.SSH.AccountMap)
	out := signedLogins(a, doc, now)
	for i, src := range out {
		out[i].Accounts = a.removed.left(a.caller.UserID.String(), src.Accounts)
		out[i].SameName = src.SameName && len(out[i].Accounts) > 0
	}
	return out
}

// signedLogins is loginSources by the signed policy alone.
func signedLogins(a access, doc policy.MachinePolicy, now time.Time) []sshLogin {
	var out []sshLogin
	if a.owner {
		login := principalsFor(a.caller, doc, a.grants, true, now)
		login.Source = sourceOwner
		return append(out, login)
	}
	if a.hasPerm(permSSH) {
		login := principalsFor(a.caller, doc, a.grants, false, now)
		login.Source = sourceGrant
		out = append(out, login)
	}
	if admin, ok := adminLogin(a, doc); ok {
		out = append(out, admin)
	}
	return out
}

// loginForAccount picks the first source that allows account and narrows it to that one account.
func loginForAccount(sources []sshLogin, account string) (sshLogin, bool) {
	for _, src := range sources {
		if slices.Contains(src.Accounts, account) {
			src.Accounts = []string{account}
			return src, true
		}
	}
	return sshLogin{}, false
}

// defaultLogin is the caller's default login (MachineDetail.sshLogin): on a lab machine the administrators' login
// wins; otherwise the first source that has any account, in precedence order.
func defaultLogin(a access, sources []sshLogin) sshLogin {
	if a.machine.Kind == kindLab {
		for _, src := range sources {
			if src.Source == sourceAdmin {
				return src
			}
		}
	}
	for _, src := range sources {
		if len(src.Accounts) > 0 {
			return src
		}
	}
	return sources[0]
}

// terminalSourceAddress is the source-address critical option of terminal certificates: loopback, both families.
const terminalSourceAddress = "127.0.0.1/32,::1/128"

// certificateDevice is the device part of a certificate key ID and, for a terminal key, the constraints it brings.
type certificateDevice struct {
	id       uuid.UUID // the row ID, which a device-bound grant names
	keyID    string
	terminal bool
	// expiresAt is the terminal key's expiry (zero for a device key).
	expiresAt time.Time
}

// certificateDeviceKey resolves deviceKeyId of POST /ssh/certificates: an active device key of the caller, or a live
// terminal key of the caller for this machine (12.8). Both are named by their row ID in the request. Both certificate
// key IDs use the sha256 key ID (policy.KeyIDFor), the one hsulabd's revocations name, so revoking the key revokes the
// certificate.
func (s *Server) certificateDeviceKey(ctx context.Context, q *db.Queries, p principal, machineID uuid.UUID, raw string) (certificateDevice, error) {
	id, err := uuid.Parse(raw)
	if err != nil {
		return certificateDevice{}, unprocessable("device_key_unknown", "deviceKeyId must be a UUID")
	}
	if key, err := q.GetDeviceKey(ctx, id); err == nil {
		if key.UserID != p.UserID || key.RevokedAt.Valid {
			return certificateDevice{}, unprocessable("device_key_unknown", "deviceKeyId is not an active key of the caller")
		}
		// A machine's own key acts for its owner for service access only, never SSH (PROTOCOL.md 12.22), as hsulabd
		// decides.
		if key.Kind == "MACHINE" {
			return certificateDevice{}, forbidden("machine_key_no_ssh")
		}
		return certificateDevice{id: key.ID, keyID: policy.KeyIDFor(key.PublicKey)}, nil
	} else if !noRows(err) {
		return certificateDevice{}, internalErr(err)
	}
	t, err := q.GetTerminalKey(ctx, id)
	if err != nil {
		if noRows(err) {
			return certificateDevice{}, unprocessable("device_key_unknown", "deviceKeyId is not an active key of the caller")
		}
		return certificateDevice{}, internalErr(err)
	}
	if t.UserID != p.UserID || t.RevokedAt.Valid || t.MachineID != machineID || !s.now().Before(t.ExpiresAt.Time) {
		return certificateDevice{}, unprocessable("device_key_unknown", "deviceKeyId is not a live terminal key of the caller for this machine")
	}
	return certificateDevice{id: t.ID, keyID: t.KeyID, terminal: true, expiresAt: t.ExpiresAt.Time}, nil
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
