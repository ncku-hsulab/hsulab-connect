// Package directory pulls Portal's signed directory snapshot (P1, keys from P2) and mirrors users,
// roles, revoked sessions and machine routes into the connect database. Only one instance holds
// the leader lock at a time.
//
// Wire format (Portal docs/CONNECT-BRIDGE.md, "P1" and "P2"):
//
//	GET {base}/api/v1/connect-bridge/stream?generation=G&digest=D
//	  200 {"kind":"snapshot","generation":N,"digest":"<64 lowercase hex>","keyId":"sha256:…",
//	       "body":"<canonical JSON text>","signature":"<base64url, no padding>"}
//	  204 nothing changed (poll again); 409 another poll holds the credential; 429 Retry-After.
//
// The Ed25519 signature covers the UTF-8 bytes of body exactly as received; body is parsed only
// after it verifies. digest is hex(SHA-256(JCS(body without issuedAt))) and is stored and echoed
// back as is. There are no deltas: every change is a full snapshot that replaces the mirror.
package directory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/accessview"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminnotify"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/machineevents"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// LeaderLockKey is the advisory lock key (hashtext of this name).
const LeaderLockKey = "hsulab-connect-directory"

// maxBody bounds one snapshot response. Portal sends the whole directory each time.
const maxBody = 8 << 20

// credentialRetry is the wait after Portal rejects the bridge credential (401/403). The credential
// needs an operator; retrying faster only adds failed requests to Portal's audit.
const credentialRetry = 10 * time.Minute

// ErrConflict is returned when another consumer holds the credential's single long poll (P1: 409).
var ErrConflict = errors.New("directory stream: another poll holds this credential")

// ErrCredentialRejected is returned for 401 and 403: the bridge credential is unknown, revoked or
// lacks the stream:read scope.
var ErrCredentialRejected = errors.New("directory stream: bridge credential rejected")

// RateLimitedError is returned for 429. After is the Retry-After value the caller must honor.
type RateLimitedError struct{ After time.Duration }

func (e *RateLimitedError) Error() string { return "directory stream: rate limited" }

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// passkeyKeyIDPattern is a passkey key ID as Portal lists it: sha256: and the lowercase hex digest.
var passkeyKeyIDPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// user, role, session and route are the projected rows. Field names match the wire format.
type user struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Email    *string  `json:"email"`
	Name     *string  `json:"name"`
	Picture  *string  `json:"picture"`
	Roles    []string `json:"roles"`
	Status   string   `json:"status"`
	// Admin is Portal's administrator flag (users[].admin in the P1 snapshot). Required: a snapshot
	// without it fails, so nothing is granted by default. The stored flag is admin && ACTIVE.
	Admin *bool `json:"admin"`
	// HasPasskey is Portal's passkey flag (PROTOCOL.md 12.1, 2026-11-30). Absent means true: a user
	// counts as having a passkey until Portal sends the field, which refuses the first-use root.
	HasPasskey *bool `json:"hasPasskey"`
	// PasskeyKeyIDs lists the signing-capable passkeys of the user (P1 users[].passkeyKeyIds, PROTOCOL.md 12.1a). Each
	// is sha256:<hex SHA-256 of the COSE_Key bytes>. Absent means none: a chain root needs a listed passkey.
	PasskeyKeyIDs []string `json:"passkeyKeyIds"`
	// Automation marks an automation test account (P1 users[].automation, PROTOCOL.md 12.1, 2026-12-04). Absent means
	// false. Its chain-key uploads are reported to Portal, and its chain is revoked when it leaves ACTIVE (D2).
	Automation *bool `json:"automation"`
}

type role struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type session struct {
	SID string `json:"sid"`
	Exp int64  `json:"exp"`
}

type route struct {
	RouteID   string  `json:"routeId"`
	Host      string  `json:"host"`
	MachineID string  `json:"machineId"`
	Service   string  `json:"service"`
	Mode      string  `json:"mode"`
	Lease     *string `json:"lease"`
	Revision  int64   `json:"revision"`
}

// snapshotBody is the canonical JSON text carried in body.
type snapshotBody struct {
	Format          int        `json:"format"`
	Generation      int64      `json:"generation"`
	KeyID           string     `json:"keyId"`
	IssuedAt        string     `json:"issuedAt"`
	Users           *[]user    `json:"users"`
	Roles           *[]role    `json:"roles"`
	RevokedSessions *[]session `json:"revokedSessions"`
	MachineRoutes   *[]route   `json:"machineRoutes"`
	// StreamKeys is the optional announcement of Portal stream keys (CONNECT-BRIDGE.md). Connect checks its
	// shape and keeps body untouched: daemons verify the endorsement chain themselves.
	StreamKeys *[]streamKey `json:"streamKeys"`
}

// streamKey is one body.streamKeys entry. Endorsement is the Ed25519 signature by prevKid over the JCS of
// {kid, notBefore, prevKid, x}; it is null for the first key and after an emergency rotation.
type streamKey struct {
	Kid         string  `json:"kid"`
	X           string  `json:"x"`
	NotBefore   string  `json:"notBefore"`
	NotAfter    *string `json:"notAfter"`
	PrevKid     *string `json:"prevKid"`
	Endorsement *string `json:"endorsement"`
}

// maxStreamKeys is the most entries Portal announces: current, next and up to twelve predecessors.
const maxStreamKeys = 14

var streamKidPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// validateStreamKeys checks the shape of body.streamKeys when Portal sends it. It does not verify
// endorsements, which the daemon does against its own pinned keys.
func validateStreamKeys(keys []streamKey) error {
	if len(keys) > maxStreamKeys {
		return fmt.Errorf("streamKeys has %d entries, at most %d are allowed", len(keys), maxStreamKeys)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if !streamKidPattern.MatchString(k.Kid) || seen[k.Kid] {
			return fmt.Errorf("streamKeys kid %q is invalid or repeated", k.Kid)
		}
		seen[k.Kid] = true
		if k.X == "" || k.NotBefore == "" {
			return errors.New("streamKeys entry is missing x or notBefore")
		}
	}
	return nil
}

// Envelope is one P1 response.
type Envelope struct {
	Kind       string `json:"kind"`
	Generation int64  `json:"generation"`
	Digest     string `json:"digest"`
	KeyID      string `json:"keyId"`
	Body       string `json:"body"`
	Signature  string `json:"signature"`
}

// Client runs the stream consumer.
type Client struct {
	st      *store.Store
	baseURL string
	token   string
	http    *http.Client
	log     *slog.Logger
	now     func() time.Time

	// trust decides administrator grants: the verified roster (adminroster.Trust). Nil computes none.
	trust *adminroster.Trust

	keys   map[string]ed25519.PublicKey
	keysAt time.Time
	// jwks is the raw P2 key set the keys above were read from. It is stored with each verified
	// snapshot so that the relay can hand daemons the proof and its keys (PROTOCOL.md 12.1a).
	jwks []byte
	// lastApplied is when the last snapshot was applied. Portal re-signs a snapshot (a new issuedAt) only when
	// asked for one, so PollOnce asks for a full one after proofRefreshAfter (PROTOCOL.md 12.1c).
	lastApplied time.Time
}

// proofRefreshAfter is how old the applied snapshot may get before PollOnce asks Portal for a fresh signature.
// hsulabd trusts a proof for five minutes from its issuedAt; Portal serves a full snapshot at most once a minute.
const proofRefreshAfter = time.Minute

// NewClient creates a consumer for the Portal origin baseURL (no trailing slash).
func NewClient(st *store.Store, baseURL, token string, log *slog.Logger, now func() time.Time) *Client {
	if now == nil {
		now = time.Now
	}
	return &Client{st: st, baseURL: baseURL, token: token, http: &http.Client{Timeout: 45 * time.Second}, log: log, now: now}
}

// WithTrust sets the administrator trust gate. Administrator grants (lab "admin" AccessView entries) and the administrator
// set that decides terminal-key reductions come from its verified roster, never from Portal's admin flag.
func (c *Client) WithTrust(t *adminroster.Trust) *Client {
	c.trust = t
	return c
}

// admins returns the trusted administrator set: empty while no gate is set or the roster does not verify.
func (c *Client) admins(ctx context.Context, q *db.Queries) (accessview.AdminSet, error) {
	if c.trust == nil {
		return accessview.AdminSet{}, nil
	}
	return c.trust.TrustedAdmins(ctx, q)
}

// PollOnce performs one long poll from the stored generation and applies the result.
func (c *Client) PollOnce(ctx context.Context) error {
	state, err := c.st.Queries().GetDirectoryState(ctx)
	gen, digest := int64(0), ""
	if err == nil {
		gen, digest = state.Generation, state.Digest
	} else if !store.IsNoRows(err) {
		return err
	}
	// An unchanged directory is never re-signed by a long poll (204), so its issuedAt would age past the
	// daemons' freshness window. Asking without a generation returns a full, freshly signed snapshot.
	if c.lastApplied.IsZero() || c.now().Sub(c.lastApplied) >= proofRefreshAfter {
		gen, digest = 0, ""
	}
	q := fmt.Sprintf("%s/api/v1/connect-bridge/stream?generation=%d&digest=%s", c.baseURL, gen, digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, q, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil
	case http.StatusOK:
	case http.StatusConflict:
		return ErrConflict
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrCredentialRejected
	case http.StatusTooManyRequests:
		return &RateLimitedError{After: retryAfter(resp.Header.Get("Retry-After"))}
	default:
		return fmt.Errorf("directory stream status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(raw) > maxBody {
		return errors.New("directory stream response too large")
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("directory envelope: %w", err)
	}
	if err := c.Apply(ctx, env); err != nil {
		return err
	}
	c.lastApplied = c.now()
	return nil
}

// retryAfter parses a Retry-After value in seconds. A missing or invalid value falls back to one
// minute, the same as Portal's snapshot rate limit window.
func retryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 {
		return time.Minute
	}
	return time.Duration(secs) * time.Second
}

// keyFor returns the P1 signing key, refetching P2 on an unknown key ID.
func (c *Client) keyFor(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	if k, ok := c.keys[keyID]; ok && c.now().Sub(c.keysAt) < time.Hour {
		return k, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/connect-bridge/stream-keys", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("stream keys status %d", resp.StatusCode)
	}
	// RFC 7517 JWK set: kid is "sha256:<hex of SHA-256(raw key)>", x is the raw 32-byte key.
	var set struct {
		Keys []struct {
			KTY string `json:"kty"`
			CRV string `json:"crv"`
			X   string `json:"x"`
			KID string `json:"kid"`
		} `json:"keys"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 64<<10 {
		return nil, errors.New("stream keys response too large")
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.KTY != "OKP" || k.CRV != "Ed25519" {
			continue
		}
		pub, err := policy.DecodeBase64URL(k.X)
		if err != nil || len(pub) != ed25519.PublicKeySize || policy.KeyIDFor(pub) != k.KID {
			continue
		}
		keys[k.KID] = pub
	}
	c.keys = keys
	c.jwks = raw
	c.keysAt = c.now()
	if k, ok := keys[keyID]; ok {
		return k, nil
	}
	return nil, errors.New("unknown stream key")
}

// VerifyEnvelope checks the Ed25519 signature over the UTF-8 bytes of body.
func (c *Client) VerifyEnvelope(ctx context.Context, env Envelope) error {
	pub, err := c.keyFor(ctx, env.KeyID)
	if err != nil {
		return err
	}
	sig, err := policy.DecodeBase64URL(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, []byte(env.Body), sig) {
		return errors.New("directory stream signature invalid")
	}
	return nil
}

// digestOfBody returns hex(SHA-256(JCS(body without issuedAt))), Portal's content digest.
func digestOfBody(body []byte) (string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return "", err
	}
	delete(members, "issuedAt")
	raw, err := json.Marshal(members)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// Apply verifies env and replaces the mirror with its snapshot in one transaction. Users that leave
// ACTIVE status (disabled or removed) have their grants revoked and reported on the feed.
func (c *Client) Apply(ctx context.Context, env Envelope) error {
	if env.Kind != "snapshot" {
		return fmt.Errorf("unsupported directory kind %q", env.Kind)
	}
	if !digestPattern.MatchString(env.Digest) {
		return errors.New("directory digest is not lowercase hex SHA-256")
	}
	if err := c.VerifyEnvelope(ctx, env); err != nil {
		return err
	}
	raw := []byte(env.Body)
	var snap snapshotBody
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&snap); err != nil {
		return fmt.Errorf("snapshot body: %w", err)
	}
	if snap.Format != 1 || snap.Generation != env.Generation || snap.KeyID != env.KeyID {
		return errors.New("snapshot body does not match its envelope")
	}
	if snap.Users == nil || snap.Roles == nil || snap.RevokedSessions == nil || snap.MachineRoutes == nil {
		return errors.New("snapshot body is missing a required array")
	}
	if snap.StreamKeys != nil {
		if err := validateStreamKeys(*snap.StreamKeys); err != nil {
			return err
		}
	}
	got, err := digestOfBody(raw)
	if err != nil {
		return fmt.Errorf("snapshot digest: %w", err)
	}
	if got != env.Digest {
		return errors.New("snapshot digest mismatch")
	}
	return c.st.InTx(ctx, func(q *db.Queries) error {
		previous, err := q.ListDirectoryUsers(ctx)
		if err != nil {
			return err
		}
		wasActive := map[string]bool{}
		var automation []uuid.UUID
		// Lab machines give current administrators an "admin" access-view entry, so a change of the admin set
		// recomputes the views of everyone who was or is an administrator (unchanged views are skipped).
		adminViews := map[uuid.UUID]bool{}
		var formerAdmins []uuid.UUID
		for _, u := range previous {
			if u.Admin {
				adminViews[u.ID] = true
				formerAdmins = append(formerAdmins, u.ID)
			}
			wasActive[u.ID.String()] = u.Status == "ACTIVE"
			if u.Automation {
				automation = append(automation, u.ID)
			}
		}
		previousRoutes, err := q.ListAllMachineRoutes(ctx)
		if err != nil {
			return err
		}
		if err := c.replaceAll(ctx, q, snap); err != nil {
			return err
		}
		// A sign-in that ended (sign-out, 登出全部, an administrator) takes its browser signing keys with it
		// (PROTOCOL.md 12.3.5). The revocations go out on the device-key feed.
		if n, err := sessionkeys.RevokeTerminalsSignedOut(ctx, q); err != nil {
			return err
		} else if n > 0 {
			c.log.Info("terminal keys revoked with their sign-in", "count", n)
		}
		if n, err := sessionkeys.RevokeSignedOut(ctx, q); err != nil {
			return err
		} else if n > 0 {
			c.log.Info("session keys revoked with their sign-in", "count", n)
		}
		keep := map[string]bool{}
		for _, u := range *snap.Users {
			keep[u.ID] = u.Status == "ACTIVE"
		}
		var left []string
		for id, active := range wasActive {
			if active && !keep[id] {
				left = append(left, id)
			}
		}
		sort.Strings(left)
		if err := emitRouteChanges(ctx, q, previousRoutes, *snap.MachineRoutes); err != nil {
			return err
		}
		trusted, err := c.admins(ctx, q)
		if err != nil {
			return err
		}
		for id := range trusted {
			adminViews[id] = true
		}
		// A user who was an administrator and is still ACTIVE, but no longer is one, loses the lab SSH rights their
		// browser terminals rely on. Their live terminal keys end with reason rights_reduced (PROTOCOL.md 12.8). A user
		// who left ACTIVE is handled with the disabled path below. "Administrator" is the verified roster's set.
		activeAdmin := trusted
		for _, id := range formerAdmins {
			if !keep[id.String()] || activeAdmin[id] {
				continue
			}
			if n, err := sessionkeys.RevokeTerminalsForRights(ctx, q, id, nil); err != nil {
				return err
			} else if n > 0 {
				c.log.Info("terminal keys revoked: administrator rights reduced", "user", id.String(), "keys", n)
			}
		}
		if err := accessview.Recompute(ctx, q, trusted, sortedUUIDs(adminViews)); err != nil {
			return err
		}
		// A generation older than the stored one means Portal no longer knows Connect's state (unknown
		// generation). Portal then rebuilds its routes from the full service set of every machine (P5).
		if prev, err := q.GetDirectoryState(ctx); err == nil && env.Generation < prev.Generation {
			n, err := machineevents.EnqueueServicesResync(ctx, q)
			if err != nil {
				return err
			}
			c.log.Warn("directory generation went back; services resynced", "machines", n)
		} else if err != nil && !store.IsNoRows(err) {
			return err
		}
		if err := q.UpsertDirectoryState(ctx, db.UpsertDirectoryStateParams{Generation: env.Generation, Digest: env.Digest}); err != nil {
			return err
		}
		// Keep the verified envelope and the key set it was checked with, for the relay's
		// DirectoryProof answer. Connect never signs this; it only stores Portal's bytes.
		if err := q.UpsertDirectoryProof(ctx, db.UpsertDirectoryProofParams{
			Body: env.Body, Signature: env.Signature, Kid: env.KeyID, Jwks: string(c.jwks),
		}); err != nil {
			return err
		}
		// D2: an automation account that is not ACTIVE (disabled, or missing from this snapshot) loses every live key
		// of its chain, MACHINE links included, as a chain reset would revoke them, but with no new root. The stored row
		// keeps automation while the account stays disabled, so this runs again on later snapshots and finds no key.
		for _, uid := range automation {
			if keep[uid.String()] {
				continue
			}
			if err := c.revokeAutomationChain(ctx, q, uid); err != nil {
				return err
			}
		}
		for _, id := range left {
			uid, err := uuid.Parse(id)
			if err != nil {
				continue
			}
			if err := c.revokeUserGrants(ctx, q, uid); err != nil {
				return err
			}
		}
		return nil
	})
}

// revokeAutomationChain revokes every live chain key of an automation account that left ACTIVE (PROTOCOL.md 12.1,
// D2). The keys go on the revocation feed and the device-key feed like a reset's, and the grants they hold or
// introduced end. No connect.chain_reset is queued: Portal audits the account change itself.
func (c *Client) revokeAutomationChain(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	admins, err := c.admins(ctx, q)
	if err != nil {
		return err
	}
	rows, n, err := devicechain.RevokeChain(ctx, q, userID, userID, devicechain.RevokeOptions{AlsoRevokeGrants: true, UnsignedReason: "directory", Admins: admins})
	if err != nil {
		return err
	}
	if err := adminnotify.KeysRevoked(ctx, q, userID, devicechain.RevokedKeyIDs(rows, "")); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	detail, err := json.Marshal(map[string]any{"reason": "automation_inactive", "revoked": n})
	if err != nil {
		return err
	}
	if err := q.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		Action: "device_chain.revoked", Subject: pgtype.Text{String: userID.String(), Valid: true}, Detail: detail,
	}); err != nil {
		return err
	}
	c.log.Info("automation account chain revoked", "user", userID.String(), "keys", n)
	return nil
}

// revokeUserGrants ends every active grant a disabled or removed user holds. Each revoked grant is a
// grant revocation; each machine that lost one also gets a user_disabled revocation so daemons can
// refuse the user as a whole.
func (c *Client) revokeUserGrants(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	grants, err := q.ListActiveGrantsForGrantee(ctx, uuid.NullUUID{UUID: userID, Valid: true})
	if err != nil {
		return err
	}
	machines := map[uuid.UUID]struct{}{}
	for _, g := range grants {
		if _, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: g.ID, MachineID: g.MachineID, RevokedByID: uuid.NullUUID{UUID: userID, Valid: true}}); err != nil {
			if store.IsNoRows(err) {
				continue
			}
			return err
		}
		mid := g.MachineID
		machines[mid] = struct{}{}
		if _, err := store.AppendFeed(ctx, q, "revocation", &mid, map[string]any{"revocationKind": "grant", "grantId": g.ID.String(), "reason": "user_disabled"}); err != nil {
			return err
		}
	}
	for mid := range machines {
		m := mid
		if _, err := store.AppendFeed(ctx, q, "revocation", &m, map[string]any{"revocationKind": "user_disabled", "userId": userID.String()}); err != nil {
			return err
		}
	}
	if err := sessionkeys.RevokeTerminalsOfUser(ctx, q, userID); err != nil {
		return err
	}
	admins, err := c.admins(ctx, q)
	if err != nil {
		return err
	}
	return accessview.Recompute(ctx, q, admins, []uuid.UUID{userID})
}

func (c *Client) replaceAll(ctx context.Context, q *db.Queries, snap snapshotBody) error {
	if err := q.DeleteAllMachineRoutes(ctx); err != nil {
		return err
	}
	if err := q.DeleteAllRevokedSessions(ctx); err != nil {
		return err
	}
	if err := q.DeleteAllDirectoryRoles(ctx); err != nil {
		return err
	}
	if err := q.DeleteAllDirectoryUsers(ctx); err != nil {
		return err
	}
	for _, r := range *snap.Roles {
		if err := upsertRole(ctx, q, r); err != nil {
			return err
		}
	}
	for _, u := range *snap.Users {
		if err := c.upsertUser(ctx, q, u); err != nil {
			return err
		}
	}
	for _, s := range *snap.RevokedSessions {
		if err := q.UpsertRevokedSession(ctx, db.UpsertRevokedSessionParams{Sid: s.SID, ExpiresAt: unixTS(s.Exp)}); err != nil {
			return err
		}
	}
	for _, rt := range *snap.MachineRoutes {
		if err := upsertRoute(ctx, q, rt); err != nil {
			return err
		}
	}
	return nil
}

// upsertUser stores a user. admin is Portal's flag and counts only while the account is ACTIVE.
func (c *Client) upsertUser(ctx context.Context, q *db.Queries, u user) error {
	id, err := uuid.Parse(u.ID)
	if err != nil {
		return fmt.Errorf("user id: %w", err)
	}
	if u.Admin == nil {
		return errors.New("user admin flag missing from the snapshot")
	}
	roles := make([]uuid.UUID, 0, len(u.Roles))
	for _, r := range u.Roles {
		rid, err := uuid.Parse(r)
		if err != nil {
			return fmt.Errorf("role id: %w", err)
		}
		roles = append(roles, rid)
	}
	admin := *u.Admin && u.Status == "ACTIVE"
	hasPasskey := u.HasPasskey == nil || *u.HasPasskey
	passkeys := make([]string, 0, len(u.PasskeyKeyIDs))
	for _, kid := range u.PasskeyKeyIDs {
		if !passkeyKeyIDPattern.MatchString(kid) {
			return fmt.Errorf("user %s: passkeyKeyIds entry is not a key ID", u.ID)
		}
		passkeys = append(passkeys, kid)
	}
	return q.UpsertDirectoryUser(ctx, db.UpsertDirectoryUserParams{
		ID: id, Username: u.Username, Email: textPtr(u.Email), Name: textPtr(u.Name), Picture: textPtr(u.Picture),
		Status: u.Status, RoleIds: roles, Admin: admin, HasPasskey: hasPasskey, PasskeyKeyIds: passkeys,
		Automation: u.Automation != nil && *u.Automation,
	})
}

func upsertRole(ctx context.Context, q *db.Queries, r role) error {
	rid, err := uuid.Parse(r.ID)
	if err != nil {
		return err
	}
	return q.UpsertDirectoryRole(ctx, db.UpsertDirectoryRoleParams{ID: rid, Name: r.Name})
}

func upsertRoute(ctx context.Context, q *db.Queries, rt route) error {
	rid, err := uuid.Parse(rt.RouteID)
	if err != nil {
		return err
	}
	mid, err := uuid.Parse(rt.MachineID)
	if err != nil {
		return err
	}
	return q.UpsertMachineRoute(ctx, db.UpsertMachineRouteParams{
		RouteID: rid, MachineID: mid, Host: rt.Host, Service: rt.Service, Mode: rt.Mode,
		Lease: textPtr(rt.Lease), Revision: rt.Revision,
	})
}

func textPtr(s *string) pgtype.Text {
	if s == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *s, Valid: true}
}

func unixTS(sec int64) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: time.Unix(sec, 0).UTC(), Valid: true}
}

// emitRouteChanges writes route_attach and route_detach feed items for the difference between the
// previous mirror and the new snapshot. An attach needs the service's port from the machine's
// services; a route whose service is unknown is not attached.
func emitRouteChanges(ctx context.Context, q *db.Queries, previous []db.DirectoryMachineRoute, next []route) error {
	prev := map[uuid.UUID]db.DirectoryMachineRoute{}
	for _, r := range previous {
		prev[r.RouteID] = r
	}
	seen := map[uuid.UUID]bool{}
	attached := map[uuid.UUID]bool{}
	ports := map[uuid.UUID]map[string]int{}
	portOf := func(machine uuid.UUID, service string) (int, bool, error) {
		if _, ok := ports[machine]; !ok {
			services, err := q.ListMachineServices(ctx, machine)
			if err != nil {
				return 0, false, err
			}
			ports[machine] = map[string]int{}
			for _, s := range services {
				ports[machine][s.Name] = int(s.Port)
			}
		}
		p, ok := ports[machine][service]
		return p, ok, nil
	}
	for _, rt := range next {
		rid, err := uuid.Parse(rt.RouteID)
		if err != nil {
			return err
		}
		mid, err := uuid.Parse(rt.MachineID)
		if err != nil {
			return err
		}
		seen[rid] = true
		old, existed := prev[rid]
		if existed && old.MachineID == mid && old.Service == rt.Service && old.Host == rt.Host && old.Revision == rt.Revision {
			continue
		}
		port, ok, err := portOf(mid, rt.Service)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		m := mid
		if _, err := store.AppendFeed(ctx, q, "route_attach", &m, map[string]any{
			"routeId": rid.String(), "service": rt.Service, "port": port,
		}); err != nil {
			return err
		}
		attached[mid] = true
	}
	// A newly attached route makes the machine's direct candidates useful now: one addresses_changed per
	// machine, rather than waiting for the next address change (P5).
	machines := make([]uuid.UUID, 0, len(attached))
	for mid := range attached {
		machines = append(machines, mid)
	}
	sort.Slice(machines, func(i, j int) bool { return machines[i].String() < machines[j].String() })
	for _, mid := range machines {
		if err := machineevents.EnqueueAddressesChanged(ctx, q, mid); err != nil {
			return err
		}
	}
	for _, old := range previous {
		if seen[old.RouteID] {
			continue
		}
		m := old.MachineID
		if _, err := store.AppendFeed(ctx, q, "route_detach", &m, map[string]any{"routeId": old.RouteID.String()}); err != nil {
			return err
		}
	}
	return nil
}

// sortedUUIDs returns the set's members in a stable order.
func sortedUUIDs(set map[uuid.UUID]bool) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}
