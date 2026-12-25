// Package api implements the Connect control API (api/openapi.yaml, base path /api/v1).
//
// The server stores and forwards signed documents and never produces one. Authorization is
// decided here from the verified Portal token, the directory mirror and the grant mirror; every
// signed change is checked with pkg/policy before it is stored.
package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"

	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// APIPrefix is the path prefix of every operation.
const APIPrefix = "/api/v1"

// maxBodyBytes caps request bodies. The largest signed document is a revocation envelope with up to
// policy.MaxChainProofs (8) chain proofs of policy.MaxChainLinks (1024) links each. A link is at most about 1 KiB of JSON
// (base64url payload and signatures), so the chains add up to about 8 MiB; 16 MiB leaves room for the envelope itself.
// Every other body is far smaller. An unauthenticated route reads at most maxPublicBodyBytes, and only after its source
// rate limit (audit F6).
const maxBodyBytes = 16 << 20

// maxPublicBodyBytes bounds the body of the unauthenticated routes (POST /enrollments without a token, POST
// /requests/{id}/deny with an action token).
const maxPublicBodyBytes = 16 << 10

// Config holds the deployment values the API needs. Validation happens in the command.
type Config struct {
	// ChainResetNotify sends connect.chain_reset when a chain is reset. Off until Portal allows the topic.
	ChainResetNotify bool
	// AuthorityNotify sends connect.authority_offered, connect.authority_decided and connect.machine_became_lab
	// (PROTOCOL.md 12.1b). Off until Portal allows the topics.
	AuthorityNotify bool
	Audience        string
	Issuer          string
	CORSOrigin      string
	WebAuthnRPID    string
	WebAuthnOrigins []string
	ActionTokenKey  []byte
	// PublicAPIBase is the externally visible API base, used in push action URLs (D4).
	PublicAPIBase string
	// PortalOrigin is the Portal origin, used in enrollment verification links.
	PortalOrigin string
	// LatestDaemonVersion is the newest hsulabd release (for MachineDetail.latestVersion). Empty when unknown.
	LatestDaemonVersion string
	// TrustedProxies are the immediate peers whose X-Forwarded-For header is honored (Traefik).
	TrustedProxies []netip.Prefix
	Now            func() time.Time
}

// MetricsSource returns usage samples held by the relay (design section 4.3, relay memory only).
// S4 provides the implementation. A nil source answers 503 for live and empty samples for history.
type MetricsSource interface {
	Samples(ctx context.Context, machineID uuid.UUID, since time.Time) ([]map[string]any, error)
}

// LiveSource is a MetricsSource that can also stream a machine's live samples. Watching switches
// the daemon to 2 s sampling; without it the live endpoint can only repeat the 60 s history.
type LiveSource interface {
	Live(ctx context.Context, machineID uuid.UUID) (<-chan map[string]any, error)
}

// SSHSigner issues Portal-certificate user certificates (internal/sshca).
type SSHSigner interface {
	CAPublicKey(ctx context.Context) (string, error)
	Sign(ctx context.Context, req sshca.Request) (sshca.Result, error)
}

// Server holds the dependencies of every handler.
type Server struct {
	meshSigner *meshsigner.Client
	st         *store.Store
	// admins caches the trusted administrator set per inputs version (audit: one query per request).
	admins   adminset.Cache
	verifier *auth.Verifier
	cfg      Config
	log      *slog.Logger
	metrics  MetricsSource
	ssh      SSHSigner
	limits   *limiter
	now      func() time.Time
	// memberKey finds a Portal member key, which may add a member's Passkey to a chain (PROTOCOL.md 12.36). Nil trusts none.
	memberKey func(id string) (ed25519.PublicKey, bool)
}

// Deps are the collaborators passed to New.
type Deps struct {
	MeshSigner *meshsigner.Client
	Store      *store.Store
	Verifier   *auth.Verifier
	Logger     *slog.Logger
	Metrics    MetricsSource
	SSH        SSHSigner
	// MemberKey is portalkeys.Members.Key.
	MemberKey func(id string) (ed25519.PublicKey, bool)
}

// New builds the server.
func New(cfg Config, d Deps) *Server {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		meshSigner: d.MeshSigner, st: d.Store, verifier: d.Verifier, cfg: cfg, log: log, metrics: d.Metrics, ssh: d.SSH,
		limits: newLimiter(now), now: now, memberKey: d.MemberKey,
	}
	return s
}

// Handler returns the HTTP handler with CORS applied to every route.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerRoutes(func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, h) })
	return apimetrics.Middleware(bodyDeadline(s.cors(mux)), false)
}

// bodyReadTimeout bounds the time a request may take to send its body (audit F6). It is a per-request read deadline
// instead of http.Server.ReadTimeout, because the live metrics stream (streamLive) clears it to stay open.
var bodyReadTimeout = 60 * time.Second

// bodyDeadline sets the read deadline of each request, so a client that trickles a body cannot hold a handler.
func bodyDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
		next.ServeHTTP(w, r)
	})
}

// registerRoutes declares every route as "METHOD /api/v1/path". It is the only place routes are
// declared, so the contract test in openapi_test.go walks the same list that the server serves and
// compares it with api/openapi.yaml.
func (s *Server) registerRoutes(route func(pattern string, h http.HandlerFunc)) {
	auth := s.authenticated

	// Unauthenticated liveness for the Portal dashboard. It does not touch the database.
	route("GET /healthz", s.healthz)

	route("POST "+APIPrefix+"/enrollments", s.createEnrollment)
	route("GET "+APIPrefix+"/enrollments/by-code/{userCode}", auth(s.previewEnrollment))
	route("GET "+APIPrefix+"/enrollments/{id}", s.getEnrollmentAny)
	route("POST "+APIPrefix+"/enrollments/{id}/approve", auth(s.approveEnrollment))
	route("POST "+APIPrefix+"/machines/{id}/rename", auth(s.renameMachine))
	route("POST "+APIPrefix+"/machines/{id}/reductions", auth(s.createReduction))
	route("GET "+APIPrefix+"/machines/by-name", auth(s.machineByName))

	route("GET "+APIPrefix+"/mesh-network", auth(s.getMeshNetwork))
	route("GET "+APIPrefix+"/mesh-network/live", auth(s.streamMeshNetwork))
	route("GET "+APIPrefix+"/mesh-groups", auth(s.listMeshGroups))
	route("POST "+APIPrefix+"/mesh-groups", auth(s.saveMeshGroup))
	route("GET "+APIPrefix+"/machines", auth(s.listMachines))
	route("GET "+APIPrefix+"/machines/{id}", auth(s.getMachine))
	route("GET "+APIPrefix+"/machines/{id}/live", auth(s.streamLive))
	route("GET "+APIPrefix+"/machines/{id}/metrics", auth(s.getMetrics))
	route("POST "+APIPrefix+"/machines/{id}/policy", auth(s.uploadPolicy))
	route("POST "+APIPrefix+"/machines/{id}/authority-changes", auth(s.proposeAuthorityChange))
	route("GET "+APIPrefix+"/machines/{id}/authority-changes", auth(s.listAuthorityChanges))
	route("GET "+APIPrefix+"/machines/{id}/authority-changes/{cid}", auth(s.getAuthorityChange))
	route("POST "+APIPrefix+"/machines/{id}/authority-changes/{cid}/accept", auth(s.acceptAuthorityChange))
	route("POST "+APIPrefix+"/machines/{id}/authority-changes/{cid}/decline", auth(s.declineAuthorityChange))
	route("POST "+APIPrefix+"/machines/{id}/authority-changes/{cid}/cancel", auth(s.cancelAuthorityChange))
	route("POST "+APIPrefix+"/machines/{id}/authority-changes/{cid}/submit", auth(s.submitAuthorityChange))
	route("GET "+APIPrefix+"/me/authority-changes", auth(s.listMyAuthorityOffers))
	route("GET "+APIPrefix+"/machines/{id}/policy/draft", auth(s.policyDraft))
	route("POST "+APIPrefix+"/machines/{id}/grants/{grantId}/revoke", auth(s.revokeGrant))
	route("POST "+APIPrefix+"/machines/{id}/commands", auth(s.createCommand))
	route("GET "+APIPrefix+"/machines/{id}/deletion", auth(s.deletionPreview))
	route("POST "+APIPrefix+"/machines/{id}/delete", auth(s.deleteMachine))
	route("GET "+APIPrefix+"/machines/{id}/ssh-host-keys", auth(s.hostKeys))
	route("PATCH "+APIPrefix+"/machines/{id}/settings", auth(s.patchMachineSettings))
	route("GET "+APIPrefix+"/machines/{id}/accounts", auth(s.listMachineAccounts))
	route("GET "+APIPrefix+"/machines/{id}/activity", auth(s.listMachineActivity))
	route("GET "+APIPrefix+"/machines/{id}/policy/history", auth(s.policyHistory))
	route("POST "+APIPrefix+"/machines/{id}/commands/{cid}/cancel", auth(s.cancelCommand))
	route("POST "+APIPrefix+"/machines/{id}/account-removals", auth(s.postAccountRemoval))
	route("GET "+APIPrefix+"/machines/{id}/account-removals/{removalId}", auth(s.getAccountRemoval))
	route("POST "+APIPrefix+"/machines/{id}/account-confirmations", auth(s.postAccountConfirmation))
	route("GET "+APIPrefix+"/machines/{id}/account-confirmations/{cid}", auth(s.getAccountConfirmation))
	route("POST "+APIPrefix+"/machines/{id}/machine-links", auth(s.postMachineLink))
	route("POST "+APIPrefix+"/machines/{id}/account-confirmations/{cid}/approve", auth(s.approveAccountConfirmation))
	route("GET "+APIPrefix+"/people", auth(s.searchPeople))
	route("PUT "+APIPrefix+"/me/mounts/{machineId}/{service}", auth(s.putMount))
	route("GET "+APIPrefix+"/device-keys/{id}/grants", auth(s.deviceKeyGrants))
	route("POST "+APIPrefix+"/device-keys/link-draft", auth(s.passkeyLinkDraft))
	route("POST "+APIPrefix+"/device-keys/reset", auth(s.resetChain))

	route("POST "+APIPrefix+"/requests", auth(s.createRequest))
	route("GET "+APIPrefix+"/requests", auth(s.listRequests))
	route("POST "+APIPrefix+"/requests/{id}/approve", auth(s.approveRequest))
	route("POST "+APIPrefix+"/requests/{id}/deny", s.denyRequest)
	route("POST "+APIPrefix+"/requests/{id}/cancel", auth(s.cancelRequest))
	route("POST "+APIPrefix+"/requests/{id}/undo-deny", auth(s.undoDeny))

	route("GET "+APIPrefix+"/device-keys", auth(s.listDeviceKeys))
	route("POST "+APIPrefix+"/device-keys", auth(s.createDeviceKey))
	route("POST "+APIPrefix+"/device-keys/{id}/revoke", auth(s.revokeDeviceKey))
	route("GET "+APIPrefix+"/device-keys/{id}/revoke-preview", auth(s.revocationPreview))
	// Pending device-link requests (PROTOCOL.md 12.1a, PK-1). The status route cannot sit under /device-keys/pending/{code}:
	// the mux would reject it against GET /device-keys/{id}/grants, so it lives under /device-link-requests.
	route("POST "+APIPrefix+"/device-keys/pending", auth(s.createPendingLink))
	route("GET "+APIPrefix+"/device-link-requests", auth(s.listPendingLinks))
	route("GET "+APIPrefix+"/device-link-requests/{code}", auth(s.getPendingLink))
	route("POST "+APIPrefix+"/device-keys/pending/{code}/link", auth(s.linkPendingDevice))

	// Login-bound browser signing and approval on another device (PROTOCOL.md 12.3.9).
	route("POST "+APIPrefix+"/session-keys", auth(s.registerSessionKey))
	route("POST "+APIPrefix+"/session-keys/{id}/revoke", auth(s.revokeSessionKey))
	route("POST "+APIPrefix+"/terminal-keys", auth(s.registerTerminalKey))
	route("DELETE "+APIPrefix+"/terminal-keys/{keyId}", auth(s.revokeTerminalKey))
	route("POST "+APIPrefix+"/signing-requests", auth(s.createSigningRequest))
	route("GET "+APIPrefix+"/signing-requests", auth(s.listSigningRequests))
	route("GET "+APIPrefix+"/signing-requests/{id}", auth(s.getSigningRequest))
	route("POST "+APIPrefix+"/signing-requests/{id}/signature", auth(s.signSigningRequest))
	route("POST "+APIPrefix+"/signing-requests/{id}/deny", auth(s.denySigningRequest))

	route("POST "+APIPrefix+"/ssh/certificates", auth(s.createSSHCertificate))
	route("GET "+APIPrefix+"/ssh/ca.pub", s.getSSHCAPublicKey)

	route("GET "+APIPrefix+"/join-tokens", auth(s.listJoinTokens))
	route("POST "+APIPrefix+"/join-tokens", auth(s.createJoinToken))
}

// cors allows exactly one origin, without credentials. Preflight requests are answered here.
// Timing-Allow-Origin lets the Portal dashboard read Resource Timing phases (DNS, connect, TTFB)
// of its calls here; without it the browser reports them as 0.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if s.cfg.CORSOrigin != "" {
			w.Header().Set("Timing-Allow-Origin", s.cfg.CORSOrigin)
		}
		origin := r.Header.Get("Origin")
		if origin != "" && origin == s.cfg.CORSOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, OPTIONS")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// principal is the authenticated caller after per-request checks.
type principal struct {
	TokenExpires time.Time
	UserID       uuid.UUID
	Username     string
	Admin        bool
	RoleIDs      []uuid.UUID
	SID          string
	// AuthTime is the token's auth_time (zero when absent). Chain reset requires a recent one.
	AuthTime time.Time
	// AMR is the token's amr: the factor behind AuthTime (nil when absent).
	AMR []string
	// HasPasskey is Portal's passkey flag for the caller (users[].hasPasskey). A user with a passkey may
	// not start a chain by first use (PROTOCOL.md 12.1, 2026-11-30).
	HasPasskey bool
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, p principal)

// authenticated wraps a handler with bearer verification and the per-request checks of design 4.3:
// exp, audience, signature (in auth.Verifier), sid not revoked, and sub ACTIVE in the directory mirror.
func (s *Server) authenticated(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			var pe *problemError
			if errors.As(err, &pe) {
				writeProblem(w, pe)
				return
			}
			writeProblem(w, &problemError{status: http.StatusInternalServerError, code: "internal", title: "Internal error"})
			return
		}
		h(w, r, p)
	}
}

func (s *Server) authenticate(r *http.Request) (principal, error) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) || len(header) == len(prefix) {
		return principal{}, unauthorized("token_missing", "Bearer token required")
	}
	claims, err := s.verifier.Verify(r.Context(), strings.TrimPrefix(header, prefix))
	if err != nil {
		s.log.Debug("token rejected", "reason", err.Error())
		return principal{}, unauthorized("token_invalid", "Invalid access token")
	}
	sub, err := uuid.Parse(claims.Subject)
	if err != nil {
		return principal{}, unauthorized("token_invalid", "Invalid access token")
	}
	q := s.st.Queries()
	du, err := signedInUser(r.Context(), q, sub, claims.SID)
	if err != nil {
		return principal{}, err
	}
	// Administrator status is the trusted set (internal/adminset), never the token's admin claim: a token can still carry
	// an old claim. It counts only in a strong session (the token's amr: Passkey, authenticator app, GitHub/Discord with
	// two-factor, or another device's approval), as in Portal; any other session acts as a plain member. A CLI token
	// carries the factor of the browser sign-in that approved it.
	admins, err := s.trustedAdmins(r.Context(), q)
	if err != nil {
		return principal{}, err
	}
	return principal{
		TokenExpires: claims.Expires, UserID: sub, Username: du.Username, Admin: admins[sub] && claims.StrongSession(), RoleIDs: du.RoleIds, SID: claims.SID, AuthTime: claims.AuthTime, AMR: claims.AMR,
		HasPasskey: du.HasPasskey,
	}, nil
}

// signedInUser returns the directory row of an ACTIVE user whose sign-in sid has not ended.
func signedInUser(ctx context.Context, q *db.Queries, userID uuid.UUID, sid string) (db.DirectoryUser, error) {
	ended, err := q.IsSessionRevoked(ctx, sid)
	if err != nil {
		return db.DirectoryUser{}, internalErr(err)
	}
	if ended {
		return db.DirectoryUser{}, unauthorized("session_revoked", "Session has ended")
	}
	user, err := q.GetDirectoryUser(ctx, userID)
	if err != nil {
		if store.IsNoRows(err) {
			return db.DirectoryUser{}, unauthorized("user_unknown", "Unknown user")
		}
		return db.DirectoryUser{}, internalErr(err)
	}
	if user.Status != "ACTIVE" {
		return db.DirectoryUser{}, &problemError{status: http.StatusForbidden, code: "user_disabled", title: "User is disabled"}
	}
	return user, nil
}

// lockOwnChain starts a change to the caller's own chain or browser keys: it locks the chain for the transaction and
// checks the sign-in again. A request may take bodyReadTimeout to send its body, so the sign-in can have ended since
// authenticate read it.
func lockOwnChain(ctx context.Context, q *db.Queries, p principal) error {
	if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
		return internalErr(err)
	}
	_, err := signedInUser(ctx, q, p.UserID, p.SID)
	return err
}

// problemError is an error that maps directly to an RFC 9457 response.
type problemError struct {
	status int
	code   string
	title  string
	detail string
	// extra fields merged into the body (for example currentVersion on 409).
	extra map[string]any
	// retryAfter in seconds, set on 429.
	retryAfter int
	// cause is the underlying error of a 5xx. It is never sent to the client or written to the log: the log gets its
	// Go type and a correlation ID (H, sanitized server errors).
	cause error
}

func (e *problemError) Error() string { return e.code }

func unauthorized(code, title string) error {
	return &problemError{status: http.StatusUnauthorized, code: code, title: title}
}

func badRequest(code, detail string) error {
	return &problemError{status: http.StatusBadRequest, code: code, title: "Bad request", detail: detail}
}

func notFound() error {
	return &problemError{status: http.StatusNotFound, code: "not_found", title: "Not found"}
}

func forbidden(code string) error {
	return &problemError{status: http.StatusForbidden, code: code, title: "Not allowed"}
}

func conflict(code, detail string) error {
	return &problemError{status: http.StatusConflict, code: code, title: "Conflict", detail: detail}
}

func unprocessable(code, detail string) error {
	return &problemError{status: http.StatusUnprocessableEntity, code: code, title: "Unprocessable", detail: detail}
}

func internalErr(err error) error {
	return &problemError{status: http.StatusInternalServerError, code: "internal", title: "Internal error", cause: err}
}

// newCorrelationID returns a random ID that ties a 5xx response to its log line.
func newCorrelationID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}

func writeProblem(w http.ResponseWriter, e *problemError) {
	body := map[string]any{
		"type":   "https://connect.hsulab.net/problems/" + e.code,
		"title":  e.title,
		"status": e.status,
		"code":   e.code,
	}
	if e.title == "" {
		body["title"] = http.StatusText(e.status)
	}
	if e.detail != "" && e.status < 500 {
		body["detail"] = e.detail
	}
	for k, v := range e.extra {
		body[k] = v
	}
	if e.retryAfter > 0 {
		w.Header().Set("Retry-After", itoa(e.retryAfter))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(body)
}

// fail writes err: problemError values keep their status, anything else becomes a 500.
// fail writes the problem for err. A 5xx carries no detail and no raw error: the response and the log share a
// correlationId, and the log records only the stable code and the Go type of the cause.
func (s *Server) fail(w http.ResponseWriter, err error) {
	var pe *problemError
	if !errors.As(err, &pe) {
		pe = &problemError{status: http.StatusInternalServerError, code: "internal", title: "Internal error", cause: err}
	}
	if pe.status < 500 {
		writeProblem(w, pe)
		return
	}
	id := newCorrelationID()
	s.log.Error("request failed", "code", pe.code, "correlationId", id, "cause", fmt.Sprintf("%T", pe.cause))
	out := *pe
	out.extra = map[string]any{"correlationId": id}
	for k, v := range pe.extra {
		out.extra[k] = v
	}
	writeProblem(w, &out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON decodes a JSON body of at most maxBodyBytes.
func readJSON(r *http.Request, out any) error {
	return readJSONLimit(r, out, maxBodyBytes)
}

// readJSONLimit decodes a JSON body of at most limit bytes.
func readJSONLimit(r *http.Request, out any, limit int) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return badRequest("body_too_large", "Request body is too large or unreadable")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return badRequest("body_required", "A JSON body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(out); err != nil {
		return badRequest("body_json", "Request body is not valid JSON for this operation")
	}
	return nil
}

func pathUUID(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return uuid.Nil, notFound()
	}
	return id, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// newToken returns n random bytes encoded as base64url without padding.
func newToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// rateLimited enforces a per-key window. Keys are caller-scoped (user ID or source).
func (s *Server) rateLimited(key string, max int, window time.Duration) error {
	ok, retry := s.limits.allow(key, max, window)
	if ok {
		return nil
	}
	apimetrics.RateLimit(key)
	return &problemError{status: http.StatusTooManyRequests, code: "rate_limited", title: "Too many requests", retryAfter: retry}
}

// limiter is a fixed-window counter per key, protecting the write endpoints. Keys whose window has passed are
// evicted by a sweep (at most once per limiterSweepEvery), so one entry per caller cannot grow without bound.
type limiter struct {
	mu        sync.Mutex
	now       func() time.Time
	seen      map[string]*limitEntry
	lastSweep time.Time
}

// limitEntry holds the request times of one key within its window.
type limitEntry struct {
	times  []time.Time
	window time.Duration
}

// limiterSweepEvery bounds how often the limiter scans its keys.
const limiterSweepEvery = time.Minute

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, seen: map[string]*limitEntry{}}
}

// prune drops the times that fall outside the entry's window and reports whether any remain.
func (e *limitEntry) prune(now time.Time) bool {
	kept := e.times[:0]
	for _, t := range e.times {
		if now.Sub(t) < e.window {
			kept = append(kept, t)
		}
	}
	e.times = kept
	return len(kept) > 0
}

func (l *limiter) allow(key string, max int, window time.Duration) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweepLocked(now)
	e, ok := l.seen[key]
	if !ok {
		e = &limitEntry{}
		l.seen[key] = e
	}
	e.window = window
	e.prune(now)
	if len(e.times) >= max {
		retry := int(e.times[0].Add(window).Sub(now).Seconds()) + 1
		return false, retry
	}
	e.times = append(e.times, now)
	return true, 0
}

// full reports whether key has no request left in its window, without taking one, and when to retry.
func (l *limiter) full(key string, max int, window time.Duration) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.seen[key]
	if !ok {
		return 0, false
	}
	e.window = window
	e.prune(now)
	if len(e.times) < max {
		return 0, false
	}
	return int(e.times[0].Add(window).Sub(now).Seconds()) + 1, true
}

// sweepLocked removes every key with no request left in its window. The caller holds l.mu.
func (l *limiter) sweepLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < limiterSweepEvery {
		return
	}
	l.lastSweep = now
	for k, e := range l.seen {
		if !e.prune(now) {
			delete(l.seen, k)
		}
	}
}

// readRaw reads a request body of at most maxBodyBytes without decoding it.
func readRaw(r *http.Request) ([]byte, error) {
	return readRawLimit(r, maxBodyBytes)
}

// readRawLimit reads a request body of at most limit bytes without decoding it.
func readRawLimit(r *http.Request, limit int) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, badRequest("body_unreadable", "Request body could not be read")
	}
	if len(raw) > limit {
		return nil, &problemError{status: http.StatusRequestEntityTooLarge, code: "body_too_large", title: "Body too large"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, badRequest("body_required", "A JSON body is required")
	}
	return raw, nil
}

// refuseRevokedKey refuses a key that was revoked before in any of the user's generations. Revocations reach every
// relay and daemon by key ID (PROTOCOL.md 12.1a), so such a key in a chain would be refused there later instead of
// here, after the person had already approved it.
func refuseRevokedKey(ctx context.Context, q *db.Queries, userID uuid.UUID, publicKey []byte, code string) error {
	revoked, err := q.DeviceKeyEverRevoked(ctx, db.DeviceKeyEverRevokedParams{UserID: userID, PublicKey: publicKey})
	if err != nil {
		return internalErr(err)
	}
	if revoked {
		return conflict(code, "this key was revoked before and cannot sign again; use another key")
	}
	return nil
}

// isUniqueViolation reports a Postgres unique constraint failure.
func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// healthz handles GET /healthz on the public listener: 200 {"ok":true}, never cached, no database call. CORS is
// the same as for every route (the Portal dashboard origin only).
func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
