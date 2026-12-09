package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// EnrollmentTTL is how long a pending enrollment waits for approval (10 minutes, design 4.1).
const EnrollmentTTL = 10 * time.Minute

// Method A (device code on the machine) is rate limited without a token: 10 per minute per IP and 60 per hour per
// network block (an IPv4 /24 or IPv6 /48). There is no global bound, so one source cannot block method A for everyone
// (audit F10).
const (
	methodAPerIPPerMinute  = 10
	methodAPerBlockPerHour = 60
)

// codeLookupsPerMinute bounds GET /enrollments/by-code per user, so guessing a code is impractical (audit F10).
const codeLookupsPerMinute = 10

// userCodeLength is the number of code characters: 10 from the 31-letter alphabet is about 49.5 bits (at least 48,
// audit F10). The code is shown as XXXXX-XXXXX.
const userCodeLength = 10

// userCodeAlphabet has no look-alike characters (no 0, O, 1, I, L).
const userCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

func validLabel(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i, c := range s {
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && i != 0 && i != len(s)-1)
		if !ok {
			return false
		}
	}
	return true
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// normalizeUserCode removes separators and case so that the typed code matches the stored hash.
func normalizeUserCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
}

// newUserCode returns XXXXX-XXXXX from the unambiguous alphabet. Each character is drawn uniformly: random bytes at
// or above the largest multiple of the alphabet size are discarded (rejection sampling), so no character is likelier.
func newUserCode() (string, error) {
	n := len(userCodeAlphabet)
	limit := 256 - 256%n
	buf := make([]byte, 0, userCodeLength)
	var raw [32]byte
	for len(buf) < userCodeLength {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		for _, b := range raw {
			if int(b) < limit && len(buf) < userCodeLength {
				buf = append(buf, userCodeAlphabet[int(b)%n])
			}
		}
	}
	half := userCodeLength / 2
	return string(buf[:half]) + "-" + string(buf[half:]), nil
}

// networkBlock is the rate-limit block of an address: its IPv4 /24 or IPv6 /48.
func networkBlock(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

func enrollmentStatus(e db.MachineEnrollment, now time.Time) string {
	switch {
	case e.ConsumedAt.Valid:
		return "APPROVED"
	case !e.ExpiresAt.Time.After(now):
		return "EXPIRED"
	default:
		return "PENDING"
	}
}

// enrollmentJSON is the public shape. The machine ID is reserved at creation (the enrollment ID).
func (s *Server) enrollmentJSON(e db.MachineEnrollment) map[string]any {
	return map[string]any{
		"id":        e.ID.String(),
		"name":      e.Name,
		"kind":      e.Kind,
		"status":    enrollmentStatus(e, s.now()),
		"expiresAt": e.ExpiresAt.Time,
		"machineId": e.ID.String(),
	}
}

// createEnrollment handles POST /enrollments. With a bearer token it is method B (CLI, returns a
// device code and the reserved machine ID). Without one it is method A (the machine shows a user
// code; the owner approves in the dashboard, and the machine polls with a poll secret).
func (s *Server) createEnrollment(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		p, err := s.authenticate(r)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.createEnrollmentB(w, r, p)
		return
	}
	s.createEnrollmentA(w, r)
}

func (s *Server) createEnrollmentB(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		PublicKey  string `json:"publicKey"`
		JoinSecret string `json:"joinSecret"`
		// NoiseKey is the machine's X25519 static key (base64url, 32 bytes). Required: the MACHINE link that
		// approval stores names it (PROTOCOL.md 12.1a, "MACHINE link").
		NoiseKey string `json:"noiseKey"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.rateLimited("enroll:"+p.UserID.String(), 5, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	pub, ok := s.validateEnrollmentFields(w, body.Name, body.Kind, body.PublicKey)
	if !ok {
		return
	}
	noise, err := policy.DecodeBase64URL(body.NoiseKey)
	if err != nil || len(noise) != 32 {
		s.fail(w, unprocessable("noise_key", "noiseKey must be a 32-byte X25519 key"))
		return
	}
	// A join token replaces the administrator requirement: its signer set is checked at redemption.
	if body.Kind == "LAB" && !p.Admin && body.JoinSecret == "" {
		s.fail(w, forbidden("admin_required"))
		return
	}
	code, err := newToken(16)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ctx := r.Context()
	enr, err := s.insertEnrollment(ctx, body.Name, body.Kind, pub, db.InsertMachineEnrollmentParams{
		UserID: uuid.NullUUID{UUID: p.UserID, Valid: true}, CodeHash: hexSHA256([]byte(code)),
	}, nil, body.JoinSecret)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.st.Queries().SetEnrollmentNoiseKey(ctx, db.SetEnrollmentNoiseKeyParams{ID: enr.ID, NoiseKey: noise}); err != nil {
		s.fail(w, internalErr(err))
		return
	}
	enr.NoiseKey = noise
	out := s.enrollmentJSON(enr)
	out["deviceCode"] = code
	out["verificationUrl"] = s.cfg.PortalOrigin + "/connect/enroll?id=" + enr.ID.String()
	// A LAB genesis must pin exactly the current administrator chains (genesisSigners). Method B signs it
	// in the CLI, which reads the set here and shows it before signing (2026-12-08).
	if body.Kind == kindLab && body.JoinSecret == "" {
		_, infos, err := s.adminSignerChains(ctx, s.st.Queries())
		if err != nil {
			s.fail(w, err)
			return
		}
		if infos == nil {
			infos = []signerInfo{}
		}
		out["signers"] = infos
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) createEnrollmentA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		PublicKey  string `json:"publicKey"`
		NoiseKey   string `json:"noiseKey"`
		JoinSecret string `json:"joinSecret"`
		// Hostname and OS are optional and self-reported; they are shown to the approver next to the
		// source address the server observed (PROTOCOL.md 12.1a, by-code requester).
		Hostname string `json:"hostname"`
		OS       string `json:"os"`
	}
	// The rate limits come before the body is read, and the body is small: this route is unauthenticated (audit F6).
	ip := s.clientIP(r)
	if err := s.rateLimited("enrollA-ip:"+ip, methodAPerIPPerMinute, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.rateLimited("enrollA-block:"+networkBlock(ip), methodAPerBlockPerHour, time.Hour); err != nil {
		s.fail(w, err)
		return
	}
	if err := readJSONLimit(r, &body, maxPublicBodyBytes); err != nil {
		s.fail(w, err)
		return
	}
	pub, ok := s.validateEnrollmentFields(w, body.Name, body.Kind, body.PublicKey)
	if !ok {
		return
	}
	noise, err := policy.DecodeBase64URL(body.NoiseKey)
	if err != nil || len(noise) != 32 {
		s.fail(w, unprocessable("noise_key", "noiseKey must be a 32-byte X25519 key"))
		return
	}
	if !validRequester(body.Hostname, body.OS) {
		s.fail(w, unprocessable("requester", "hostname must be a DNS name and os 1..64 printable characters"))
		return
	}
	userCode, err := newUserCode()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	pollSecret, err := newToken(24)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	enr, err := s.insertEnrollment(r.Context(), body.Name, body.Kind, pub, db.InsertMachineEnrollmentParams{
		CodeHash: hexSHA256([]byte(normalizeUserCode(userCode))),
	}, &methodAExtra{
		pollHash: hexSHA256([]byte(pollSecret)), noise: noise,
		requester: requesterInfo{hostname: body.Hostname, os: body.OS, ip: ip},
	}, body.JoinSecret)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := s.enrollmentJSON(enr)
	out["userCode"] = userCode
	out["verificationUri"] = s.cfg.PortalOrigin + "/connect/enroll"
	out["pollSecret"] = pollSecret
	writeJSON(w, http.StatusCreated, out)
}

type methodAExtra struct {
	pollHash string
	noise    []byte
	// requester is what the machine reported about itself, plus the address the server observed.
	requester requesterInfo
}

// requesterInfo describes the machine that asks for an enrollment (method A). Hostname and OS are
// self-reported and shown as such; IP is the address the server observed.
type requesterInfo struct {
	hostname string
	os       string
	ip       string
}

var (
	requesterHostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	requesterOSRe       = regexp.MustCompile(`^[ -~]{1,64}$`)
)

// validRequester checks the self-reported hostname and OS. Empty values are allowed.
func validRequester(hostname, osName string) bool {
	if hostname != "" && !requesterHostnameRe.MatchString(hostname) {
		return false
	}
	return osName == "" || requesterOSRe.MatchString(osName)
}

// nullableText stores an optional string: empty means NULL.
func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

// requesterJSON is the requester block of the by-code preview.
func requesterJSON(e db.MachineEnrollment) map[string]any {
	return map[string]any{
		"hostname": textOrNil(e.RequesterHostname),
		"os":       textOrNil(e.RequesterOs),
		"ip":       textOrNil(e.RequesterIp),
	}
}

// validateEnrollmentFields checks the name, kind and machine key. It writes the problem and returns false.
func (s *Server) validateEnrollmentFields(w http.ResponseWriter, name, kind, publicKey string) ([]byte, bool) {
	if !validLabel(name) {
		s.fail(w, unprocessable("machine_name", "name must be a DNS label"))
		return nil, false
	}
	if kind != "PERSONAL" && kind != "LAB" {
		s.fail(w, unprocessable("machine_kind", "kind must be PERSONAL or LAB"))
		return nil, false
	}
	pub, err := policy.DecodeBase64URL(publicKey)
	if err != nil || len(pub) != 32 {
		s.fail(w, unprocessable("machine_key", "publicKey must be a 32-byte Ed25519 key"))
		return nil, false
	}
	return pub, true
}

// insertEnrollment checks name and key uniqueness (a name renamed away from within 30 days is
// still reserved) and stores the pending row with a 10 minute window. A non-empty joinSecret
// redeems a LAB join token in the same transaction and pins its signer set at approval.
func (s *Server) insertEnrollment(ctx context.Context, name, kind string, pub []byte, base db.InsertMachineEnrollmentParams, a *methodAExtra, joinSecret string) (db.MachineEnrollment, error) {
	var enr db.MachineEnrollment
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		var err error
		enr, err = s.insertEnrollmentTx(ctx, q, name, kind, pub, base, a, joinSecret)
		return err
	})
	return enr, err
}

func (s *Server) insertEnrollmentTx(ctx context.Context, q *db.Queries, name, kind string, pub []byte, base db.InsertMachineEnrollmentParams, a *methodAExtra, joinSecret string) (db.MachineEnrollment, error) {
	if _, err := q.GetMachineByName(ctx, name); err == nil {
		return db.MachineEnrollment{}, conflict("machine_name_taken", "a machine with this name exists")
	} else if !noRows(err) {
		return db.MachineEnrollment{}, internalErr(err)
	}
	if _, err := q.GetMachineAliasTarget(ctx, name); err == nil {
		return db.MachineEnrollment{}, conflict("machine_name_recent", "this name was used by a machine renamed within 30 days")
	} else if !noRows(err) {
		return db.MachineEnrollment{}, internalErr(err)
	}
	if _, err := q.GetMachineByKeyFingerprint(ctx, hexSHA256(pub)); err == nil {
		return db.MachineEnrollment{}, conflict("machine_key_taken", "this machine key is already enrolled")
	} else if !noRows(err) {
		return db.MachineEnrollment{}, internalErr(err)
	}
	var tokenID uuid.NullUUID
	if joinSecret != "" {
		if kind != kindLab {
			return db.MachineEnrollment{}, unprocessable("join_kind", "a join token enrolls LAB machines only")
		}
		id, err := s.redeemJoinToken(ctx, q, joinSecret)
		if err != nil {
			return db.MachineEnrollment{}, err
		}
		tokenID = uuid.NullUUID{UUID: id, Valid: true}
	}
	id := uuid.New()
	expires := pgtype.Timestamptz{Time: s.now().Add(EnrollmentTTL), Valid: true}
	var enr db.MachineEnrollment
	var err error
	if a == nil {
		base.ID, base.Name, base.Kind, base.PublicKey, base.ExpiresAt = id, name, kind, pub, expires
		enr, err = q.InsertMachineEnrollment(ctx, base)
	} else {
		enr, err = q.InsertMachineEnrollmentMethodA(ctx, db.InsertMachineEnrollmentMethodAParams{
			ID: id, CodeHash: base.CodeHash, PublicKey: pub, Name: name, Kind: kind, ExpiresAt: expires,
			PollHash: pgtype.Text{String: a.pollHash, Valid: true}, NoiseKey: a.noise,
			RequesterHostname: nullableText(a.requester.hostname), RequesterOs: nullableText(a.requester.os),
			RequesterIp: nullableText(a.requester.ip),
		})
	}
	if err != nil {
		if isUniqueViolation(err) {
			return db.MachineEnrollment{}, conflict("enrollment_conflict", "retry the enrollment")
		}
		return db.MachineEnrollment{}, internalErr(err)
	}
	if tokenID.Valid {
		if err := q.SetEnrollmentJoinToken(ctx, db.SetEnrollmentJoinTokenParams{ID: enr.ID, JoinTokenID: tokenID}); err != nil {
			return db.MachineEnrollment{}, internalErr(err)
		}
		enr.JoinTokenID = tokenID
	}
	if err := s.audit(ctx, q, uuid.Nil, nil, "enrollment.created", name, map[string]any{"kind": kind}); err != nil {
		return db.MachineEnrollment{}, err
	}
	return enr, nil
}

// clientIP returns the caller's address for rate limits. X-Forwarded-For is read only when the
// immediate peer is one of TrustedProxies (CONNECT_TRUSTED_PROXY_CIDRS). The rightmost entry that is
// not a trusted proxy is the client; anything else falls back to the peer address.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.trustedProxy(peer) {
		return host
	}
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if !s.trustedProxy(addr) {
			return addr.String()
		}
	}
	return host
}

func (s *Server) trustedProxy(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// getEnrollmentAny handles GET /enrollments/{id}. A poll secret header selects method A (the machine
// polls without a token); otherwise the bearer token of the enrolling or approving user is needed.
func (s *Server) getEnrollmentAny(w http.ResponseWriter, r *http.Request) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	enr, err := s.st.Queries().GetMachineEnrollment(r.Context(), id)
	if err != nil {
		if noRows(err) {
			s.fail(w, notFound())
			return
		}
		s.fail(w, internalErr(err))
		return
	}
	if secret := r.Header.Get("X-Enrollment-Secret"); secret != "" {
		if enr.Method != "A" || !enr.PollHash.Valid || subtle.ConstantTimeCompare([]byte(hexSHA256([]byte(secret))), []byte(enr.PollHash.String)) != 1 {
			s.fail(w, notFound())
			return
		}
		out := s.enrollmentJSON(enr)
		if enr.ConsumedAt.Valid {
			out["signerChainFingerprint"] = enr.SignerChainFingerprint.String
			out["approval"] = rawOrNil(enr.GenesisPolicy)
			// The chain proof for the machine's forwards: the owner's chain links, then the approval bundle (PROTOCOL.md 12.1a).
			if proof, ok, err := s.machineProofFor(r.Context(), enr); err != nil {
				s.fail(w, err)
				return
			} else if ok {
				out["machineProof"] = proof
			}
			// The same words the approval returned (I3): the machine key and the pinned signer chains.
			out["machineWords"] = joinWords(wordlist.Fingerprint(enr.PublicKey))
			if doc, ok := genesisOf(enr.GenesisPolicy); ok {
				pins := make([]policy.SignerChain, 0, len(doc.Signers))
				pins = append(pins, doc.Signers...)
				out["signerChainWords"] = joinWords(wordlist.Fingerprint([]byte(signerLines(pins))))
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	p, err := s.authenticate(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	owner := (enr.UserID.Valid && enr.UserID.UUID == p.UserID) || (enr.ApprovedByUserID.Valid && enr.ApprovedByUserID.UUID == p.UserID)
	if !owner {
		s.fail(w, notFound())
		return
	}
	writeJSON(w, http.StatusOK, s.enrollmentJSON(enr))
}

func rawOrNil(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return json.RawMessage(raw)
}

// approveEnrollment handles POST /enrollments/{id}/approve (bearer token). Method B supplies the deviceCode and
// method A the userCode, each with `approval`: one signed enrollment approval bundle (PROTOCOL.md 12.1a, "Design:
// enrollment approval bundle"). The bundle carries the genesis (version 1 of the machine) and the MACHINE link; one
// signature by a key of the approver's chain covers both. The approver's signing key and chain proof are inside the
// bundle envelope.
//
// The kind is the genesis document's kind. A LAB genesis needs an administrator approver and pins the current
// administrator chains; a signed join token fixes the kind to LAB and pins its own signers. The bundle's signer must
// be a member of a pinned chain, and the genesis owner must be the approving user.
func (s *Server) approveEnrollment(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		DeviceCode string          `json:"deviceCode"`
		UserCode   string          `json:"userCode"`
		Kind       string          `json:"kind"`
		Approval   json.RawMessage `json:"approval"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		s.fail(w, badRequest("body_json", "invalid JSON"))
		return
	}
	if len(body.Approval) == 0 || (body.DeviceCode == "" && body.UserCode == "") {
		s.fail(w, badRequest("body_json", "a code and the enrollment approval are required"))
		return
	}
	if body.Kind != "" && body.Kind != kindPersonal && body.Kind != kindLab {
		s.fail(w, unprocessable("kind", "kind must be PERSONAL or LAB"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Approval)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	// The kind only chooses which signer set to pin. AcceptApproval verifies the whole bundle against that set,
	// so a wrong kind cannot pass.
	preKind, err := approvalKindOf(env)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		enr, err := q.GetMachineEnrollment(ctx, id)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		var presented string
		if enr.Method == "A" {
			presented = normalizeUserCode(body.UserCode)
		} else {
			if !enr.UserID.Valid || enr.UserID.UUID != p.UserID {
				return notFound()
			}
			presented = body.DeviceCode
		}
		if subtle.ConstantTimeCompare([]byte(hexSHA256([]byte(presented))), []byte(enr.CodeHash)) != 1 {
			return forbidden("device_code_mismatch")
		}
		if enr.ConsumedAt.Valid {
			return conflict("enrollment_consumed", "already approved")
		}
		if !enr.ExpiresAt.Time.After(s.now()) {
			return conflict("enrollment_expired", "the enrollment expired")
		}
		kind := preKind
		if body.Kind != "" && body.Kind != kind {
			return unprocessable("kind_mismatch", "kind differs from the signed genesis document")
		}
		if enr.JoinTokenID.Valid && kind != kindLab {
			return unprocessable("kind_fixed", "a join token fixes the kind to LAB")
		}
		if kind == kindLab && !p.Admin && !enr.JoinTokenID.Valid {
			return forbidden("admin_required")
		}
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		pins, err := s.genesisSigners(ctx, q, enr, kind, p.UserID, rows)
		if err != nil {
			return err
		}
		revoked, err := revokedSignerKeys(ctx, q, pins)
		if err != nil {
			return err
		}
		state := policy.NewMachineState(enr.ID.String(), policy.KeyIDFor(enr.PublicKey), pins)
		state.RevokedKeys = revoked
		doc, next, err := state.AcceptApproval(env, s.policyVerifier(), s.now())
		if err != nil {
			return rejectPolicy(err)
		}
		if doc.Kind != kind {
			return unprocessable("document_invalid", "genesis kind changed while approving")
		}
		// The genesis owner is the approving user: the enrolling person for personal machines, the
		// enrolling administrator for lab machines (PROTOCOL.md 12.1, "Genesis owner").
		if doc.OwnerUserID != p.UserID.String() {
			return unprocessable("owner_mismatch", "ownerUserId must be the approving user")
		}
		canonical, err := env.Canonical()
		if err != nil {
			return internalErr(err)
		}
		m, err := q.InsertMachine(ctx, db.InsertMachineParams{
			ID: enr.ID, Name: enr.Name, Kind: kind, OwnerUserID: p.UserID, PublicKey: enr.PublicKey,
			KeyFingerprint: hexSHA256(enr.PublicKey), PolicyVersion: int64(next.Version), //nolint:gosec // versions are small counters
			PolicyHeadHash: pgtype.Text{String: next.HeadHash, Valid: true}, PolicyEnvelope: canonical,
			NoiseKey: enr.NoiseKey,
		})
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("machine_name_taken", "a machine with this name or key exists")
			}
			return internalErr(err)
		}
		// The MACHINE link inside the bundle is stored as the chain entry of the approver's chain (the bundle is its link).
		if err := s.storeMachineLink(ctx, q, p.UserID, rows, enr.PublicKey, enr.NoiseKey, canonical); err != nil {
			return err
		}
		fingerprint := signerChainFingerprint(pins)
		if _, err := q.StoreEnrollmentApproval(ctx, db.StoreEnrollmentApprovalParams{
			ID: enr.ID, ApprovedByUserID: uuid.NullUUID{UUID: p.UserID, Valid: true}, GenesisPolicy: canonical,
			SignerChainFingerprint: pgtype.Text{String: fingerprint, Valid: true},
		}); err != nil {
			return internalErr(err)
		}
		n, err := q.ConsumeMachineEnrollment(ctx, db.ConsumeMachineEnrollmentParams{ID: enr.ID, MachineID: uuid.NullUUID{UUID: m.ID, Valid: true}})
		if err != nil || n == 0 {
			return conflict("enrollment_consumed", "already approved")
		}
		if err := s.mirrorPolicy(ctx, q, p.UserID, m.ID, doc, nil, nil, next.Version, env.Signatures[0].KeyID, nil); err != nil {
			return err
		}
		if err := s.recordPolicyVersion(ctx, q, p.UserID, m.ID, next.Version, next.HeadHash, env.Signatures[0].KeyID, canonical, doc.IssuedAt.Time); err != nil {
			return err
		}
		if _, err := store.AppendFeed(ctx, q, "machine_key", &m.ID, map[string]any{
			"machineId": m.ID.String(), "keyId": "sha256:" + hexSHA256(enr.PublicKey), "publicKey": policy.EncodeBase64URL(enr.PublicKey),
			"noiseKey": policy.EncodeBase64URL(enr.NoiseKey), "autoUpdate": m.AutoUpdate,
			// The relay keys the machine's owner (access views, owner pushes) on this field (feed.go applyMachineKey).
			"ownerUserId": internalfeed.FeedOwner(m.Kind, m.OwnerUserID),
		}); err != nil {
			return internalErr(err)
		}
		if _, err := store.AppendFeed(ctx, q, "policy", &m.ID, map[string]any{
			"version": next.Version, "headHash": next.HeadHash, "envelope": string(canonical),
		}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &m.ID, "machine.enrolled", m.Name, map[string]any{"kind": m.Kind, "method": enr.Method}); err != nil {
			return err
		}
		if err := s.recordAutomationSigned(ctx, q, env, &m.ID); err != nil {
			return err
		}
		out, err = s.machineDetail(ctx, decideAccess(p, m, nil, s.now()))
		if err != nil {
			return err
		}
		out["signers"] = s.signerList(ctx, q, pins)
		out["signerChainFingerprint"] = fingerprint
		out["signerChainWords"] = joinWords(wordlist.Fingerprint([]byte(signerLines(pins))))
		// EnrollmentApproval (I3): the words the daemon shows, for the machine key and the signer chains.
		out["machineId"] = m.ID.String()
		out["machineWords"] = joinWords(wordlist.Fingerprint(m.PublicKey))
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// approvalKindOf reads the kind of the genesis inside an approval bundle before its signers are chosen. It checks
// only the bundle's type and the kind field; AcceptApproval verifies the rest.
func approvalKindOf(env policy.Envelope) (string, error) {
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return "", unprocessable("document_invalid", "payload is not base64url")
	}
	var pre struct {
		Type    string `json:"type"`
		Genesis struct {
			Kind string `json:"kind"`
		} `json:"genesis"`
	}
	if err := json.Unmarshal(payload, &pre); err != nil {
		return "", unprocessable("document_invalid", "payload is not a JSON object")
	}
	if pre.Type != policy.TypeEnrollmentApproval {
		return "", unprocessable("document_invalid", "the approval must be an enrollment approval bundle")
	}
	if pre.Genesis.Kind != kindPersonal && pre.Genesis.Kind != kindLab {
		return "", unprocessable("document_invalid", "genesis kind must be PERSONAL or LAB")
	}
	return pre.Genesis.Kind, nil
}

// genesisOf returns the genesis document inside an approval bundle, for display and signer lists.
func genesisOf(bundle []byte) (policy.MachinePolicy, bool) {
	if len(bundle) == 0 {
		return policy.MachinePolicy{}, false
	}
	env, err := policy.DecodeEnvelope(bundle)
	if err != nil {
		return policy.MachinePolicy{}, false
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.MachinePolicy{}, false
	}
	var b struct {
		Genesis policy.MachinePolicy `json:"genesis"`
	}
	if err := json.Unmarshal(payload, &b); err != nil {
		return policy.MachinePolicy{}, false
	}
	return b.Genesis, true
}

// genesisSigners returns the signer chains a genesis of this kind pins, and whether the document must
// list exactly those chains. A join token pins its own signers. A LAB genesis pins the current
// administrator chains. A personal genesis pins the approver's own chain.
func (s *Server) genesisSigners(ctx context.Context, q *db.Queries, enr db.MachineEnrollment, kind string, approver uuid.UUID, rows []db.UserDeviceKey) ([]policy.SignerChain, error) {
	switch {
	case enr.JoinTokenID.Valid:
		pins, err := s.joinTokenSigners(ctx, q, enr.JoinTokenID.UUID)
		return pins, err
	case kind == kindLab:
		pins, _, err := s.adminSignerChains(ctx, q)
		if err != nil {
			return nil, err
		}
		if len(pins) == 0 {
			return nil, unprocessable("no_admin_signers", "no administrator with a device chain can sign a lab machine")
		}
		return pins, nil
	default:
		root, ok := chainRootKeyID(rows)
		if !ok {
			return nil, unprocessable("no_signer_chain", "the approver has no chain root")
		}
		return []policy.SignerChain{{UserID: approver.String(), RootKeyID: root}}, nil
	}
}

// adminSignerChains lists the administrator chains that may sign for a lab machine: the trusted pins of internal/adminset.
// Each carries the display name of its user.
func (s *Server) adminSignerChains(ctx context.Context, q *db.Queries) ([]policy.SignerChain, []signerInfo, error) {
	pins, err := s.trustedPins(ctx, q)
	if err != nil {
		return nil, nil, internalErr(err)
	}
	return pins, s.signerList(ctx, q, pins), nil
}

// signerInfo is one signer shown to the approver: who, and which chain root.
type signerInfo struct {
	UserID    string `json:"userId"`
	Name      string `json:"name"`
	RootKeyID string `json:"chainRootKeyId"`
}

// signerList names the pinned signers for the approver.
func (s *Server) signerList(ctx context.Context, q *db.Queries, pins []policy.SignerChain) []signerInfo {
	out := make([]signerInfo, 0, len(pins))
	for _, sg := range pins {
		info := signerInfo{UserID: sg.UserID, RootKeyID: sg.RootKeyID}
		if uid, err := uuid.Parse(sg.UserID); err == nil {
			if du, err := q.GetDirectoryUser(ctx, uid); err == nil {
				info.Name = displayName(du)
			}
		}
		out = append(out, info)
	}
	return out
}

// displayName is the name shown for a directory user: the display name, or the username.
func displayName(u db.DirectoryUser) string {
	if u.Name.Valid && u.Name.String != "" {
		return u.Name.String
	}
	return u.Username
}

// signerLines is the canonical text of a signer set: sorted "userId rootKeyId" lines.
func signerLines(signers []policy.SignerChain) string {
	lines := make([]string, 0, len(signers))
	for _, sg := range signers {
		lines = append(lines, sg.UserID+" "+sg.RootKeyID)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// storeMachineLink verifies a MACHINE device link from the approver's chain and stores it as a
// chain entry. The link must name this machine's Ed25519 key and its Noise key, and it must replay
// on the approver's chain at the position the chain's link list gives (PROTOCOL.md 12.1a).
func (s *Server) storeMachineLink(ctx context.Context, q *db.Queries, owner uuid.UUID, rows []db.UserDeviceKey, machinePub, noisePub []byte, raw json.RawMessage) error {
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return unprocessable("machine_link_invalid", err.Error())
	}
	chain, err := s.chainOf(ctx, rows, owner.String())
	if err != nil {
		return err
	}
	link, _, err := chain.AcceptLink(env, s.policyVerifier())
	if err != nil {
		return rejectPolicy(err)
	}
	if link.Kind != policy.KindMachine {
		return unprocessable("machine_link_invalid", "the link is not a MACHINE link")
	}
	if link.NewKey.KeyID != policy.KeyIDFor(machinePub) || link.NoiseKey != policy.EncodeBase64URL(noisePub) {
		return unprocessable("machine_link_mismatch", "the link names another machine key or Noise key")
	}
	signerKeyID := env.Signatures[0].KeyID
	var signedBy uuid.NullUUID
	for _, k := range rows {
		if !k.RevokedAt.Valid && policy.KeyIDFor(k.PublicKey) == signerKeyID {
			signedBy = uuid.NullUUID{UUID: k.ID, Valid: true}
			break
		}
	}
	if !signedBy.Valid {
		return unprocessable("signer_not_in_chain", "the signing key is not an active chain key")
	}
	signature, err := policy.DecodeBase64URL(env.Signatures[0].Signature)
	if err != nil {
		return unprocessable("signature_encoding", "signature is not base64url")
	}
	linkRaw, err := env.Canonical()
	if err != nil {
		return internalErr(err)
	}
	if _, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID:       owner,
		Kind:         "MACHINE",
		PublicKey:    machinePub,
		Label:        link.Label,
		SignedByID:   signedBy,
		Signature:    signature,
		ChainSeq:     int32(link.ChainSeq), //nolint:gosec // chain positions are small counters
		LinkEnvelope: linkRaw,
	}); err != nil {
		if isUniqueViolation(err) {
			return conflict("device_key_duplicate", "this machine key is already in the chain")
		}
		return internalErr(err)
	}
	return nil
}

// signerChainFingerprint identifies the pinned signer set: SHA-256 over the sorted "userId rootKeyId"
// lines. The enrolling user compares it with the value the daemon shows (method A).
func signerChainFingerprint(signers []policy.SignerChain) string {
	return "sha256:" + hexSHA256([]byte(signerLines(signers)))
}

// previewEnrollment handles GET /enrollments/by-code/{userCode} (bearer token). The approver sees
// the pending method A enrollment before signing: the kind (`?kind=PERSONAL|LAB`, default the
// requested kind, LAB for a join token), the signer chains the genesis pins with their names and
// roots, the chain fingerprint as words, and an unsigned genesis draft (payload and challenge).
// The draft is a convenience; the approver checks it and signs it, and approval re-verifies it.
func (s *Server) previewEnrollment(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.rateLimited("code-lookup:"+p.UserID.String(), codeLookupsPerMinute, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	code := normalizeUserCode(r.PathValue("userCode"))
	ctx := r.Context()
	q := s.st.Queries()
	enr, err := q.GetMachineEnrollmentByCodeHash(ctx, hexSHA256([]byte(code)))
	if err != nil {
		if noRows(err) {
			s.fail(w, notFound())
			return
		}
		s.fail(w, internalErr(err))
		return
	}
	if enr.Method != "A" || enr.ConsumedAt.Valid || !enr.ExpiresAt.Time.After(s.now()) {
		s.fail(w, notFound())
		return
	}
	kind := enr.Kind
	if q := r.URL.Query().Get("kind"); q != "" {
		kind = q
	}
	if kind != kindPersonal && kind != kindLab {
		s.fail(w, unprocessable("kind", "kind must be PERSONAL or LAB"))
		return
	}
	if enr.JoinTokenID.Valid {
		kind = kindLab
	}
	if kind == kindLab && !p.Admin && !enr.JoinTokenID.Valid {
		s.fail(w, forbidden("admin_required"))
		return
	}
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	pins, err := s.genesisSigners(ctx, q, enr, kind, p.UserID, rows)
	if err != nil {
		s.fail(w, err)
		return
	}
	draft := policy.MachinePolicy{
		Type:          policy.TypeMachinePolicy,
		MachineID:     enr.ID.String(),
		MachineKeyID:  policy.KeyIDFor(enr.PublicKey),
		NoiseKeyID:    policy.KeyIDFor(enr.NoiseKey),
		OwnerUserID:   p.UserID.String(),
		Version:       1,
		PrevHash:      "",
		Kind:          kind,
		Signers:       pins,
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{},
		Grants:        []policy.Grant{},
		IssuedAt:      policy.NewTimestamp(s.now()),
	}
	// The MACHINE link sits at the approver's next chain position, so the draft names that position (PROTOCOL.md 12.1a).
	approverChain, err := s.chainOf(ctx, rows, p.UserID.String())
	if err != nil {
		s.fail(w, err)
		return
	}
	machineKey, err := policy.NewEd25519Key(enr.PublicKey)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: p.UserID.String(), ChainSeq: approverChain.Length, PrevHash: approverChain.HeadHash,
		NewKey: machineKey.Ref(enr.Name), NoiseKey: policy.EncodeBase64URL(enr.NoiseKey), Label: enr.Name, Kind: policy.KindMachine,
	}
	raw, err := policy.NewApprovalPayload(draft, link)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	signers := s.signerList(ctx, q, pins)
	fingerprint := signerChainFingerprint(pins)
	writeJSON(w, http.StatusOK, map[string]any{
		"machineId":              enr.ID.String(),
		"name":                   enr.Name,
		"kind":                   kind,
		"joinTokenFixesKind":     enr.JoinTokenID.Valid,
		"signers":                signers,
		"signerChainFingerprint": fingerprint,
		"signerChainWords":       joinWords(wordlist.Fingerprint([]byte(signerLines(pins)))),
		"approvalDraft": map[string]any{
			"payload":   policy.EncodeBase64URL(raw),
			"challenge": policy.HashBase64URL(raw),
		},
		"requester": requesterJSON(enr),
	})
}
