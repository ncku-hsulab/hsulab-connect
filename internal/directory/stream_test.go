package directory_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// portal is a fake P1/P2. It serves one prepared response at a time.
type portal struct {
	mu   sync.Mutex
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	next []byte
	srv  *httptest.Server
	// queries records the raw query of every stream request (generation and digest).
	queries []string
}

func newPortal(t *testing.T) *portal {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &portal{pub: pub, priv: priv}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/connect-bridge/stream-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "x": policy.EncodeBase64URL(p.pub),
				"kid": policy.KeyIDFor(p.pub), "alg": "EdDSA", "use": "sig",
			}}})
		case "/api/v1/connect-bridge/stream":
			p.mu.Lock()
			body := p.next
			p.queries = append(p.queries, r.URL.RawQuery)
			p.mu.Unlock()
			if body == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// snapshotInput is the projection without the envelope fields.
type snapshotInput struct {
	Users           []map[string]any `json:"users"`
	Roles           []map[string]any `json:"roles"`
	RevokedSessions []map[string]any `json:"revokedSessions"`
	MachineRoutes   []map[string]any `json:"machineRoutes"`
}

// sign builds a P1 envelope the way Portal does: canonical body text, signature over its bytes, and
// digest over the canonical body without issuedAt.
func (p *portal) sign(t *testing.T, gen int64, in snapshotInput) []byte {
	t.Helper()
	members := map[string]any{
		"format": 1, "generation": gen, "keyId": policy.KeyIDFor(p.pub), "issuedAt": "2026-11-29T00:00:00.000Z",
		"users": in.Users, "roles": in.Roles, "revokedSessions": in.RevokedSessions, "machineRoutes": in.MachineRoutes,
	}
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	body, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	delete(members, "issuedAt")
	noIssued, _ := json.Marshal(members)
	canonicalNoIssued, err := jcs.Canonicalize(noIssued)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonicalNoIssued)
	env := map[string]any{
		"kind": "snapshot", "generation": gen, "digest": hex.EncodeToString(sum[:]),
		"keyId": policy.KeyIDFor(p.pub), "body": string(body),
		"signature": policy.EncodeBase64URL(ed25519.Sign(p.priv, body)),
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *portal) serve(raw []byte) {
	p.mu.Lock()
	p.next = raw
	p.mu.Unlock()
}

func countWhere(t *testing.T, st *store.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func userRow(id uuid.UUID, username, status string, roles ...string) map[string]any {
	if roles == nil {
		roles = []string{}
	}
	return map[string]any{
		"id": id.String(), "username": username, "email": nil, "name": nil, "picture": nil,
		"status": status, "roles": roles, "admin": false,
	}
}

// TestSnapshotDisableRevokesGrants: a user leaving ACTIVE in a snapshot loses their grants (feed items),
// and revoked sessions are mirrored.
func TestSnapshotDisableRevokesGrants(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	p := newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)

	owner, grantee := uuid.New(), uuid.New()
	active := snapshotInput{
		Users:           []map[string]any{userRow(owner, "owner", "ACTIVE"), userRow(grantee, "grantee", "ACTIVE")},
		Roles:           []map[string]any{},
		RevokedSessions: []map[string]any{{"sid": "s1", "exp": 4102444800}},
		MachineRoutes:   []map[string]any{},
	}
	p.serve(p.sign(t, 1, active))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_users"); n != 2 {
		t.Fatalf("users %d", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_revoked_sessions WHERE sid = 's1'"); n != 1 {
		t.Fatalf("revoked session not mirrored")
	}

	machine := storetest.SeedMachine(t, st, "gpu1")
	if _, err := st.Pool().Exec(ctx, `INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version)
		VALUES ($1, $2, $3, '{VIEW}', 1)`, uuid.New(), machine, grantee); err != nil {
		t.Fatal(err)
	}

	disabled := active
	disabled.Users = []map[string]any{userRow(owner, "owner", "ACTIVE"), userRow(grantee, "grantee", "DISABLED")}
	p.serve(p.sign(t, 2, disabled))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM machine_grants WHERE grantee_user_id = $1 AND revoked_at IS NOT NULL", grantee); n != 1 {
		t.Fatalf("grant of disabled user not revoked")
	}
	if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'grant_revoked' AND payload->>'reason' = 'user_disabled'"); n != 1 {
		t.Fatalf("grant revocation feed item missing")
	}
	if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'user_disabled' AND payload->>'userId' = $1", grantee.String()); n != 1 {
		t.Fatalf("user_disabled feed item missing")
	}
	if g, err := st.Queries().GetDirectoryState(ctx); err != nil || g.Generation != 2 {
		t.Fatalf("generation %v err %v", g.Generation, err)
	}
	// A repeated 204-free poll with the same content keeps the mirror consistent (no duplicate revocations).
	p.serve(p.sign(t, 3, disabled))
	if err := client.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM feed_items WHERE kind = 'access_change' AND payload->>'changeKind' = 'user_disabled'"); n != 1 {
		t.Fatalf("user_disabled emitted again for an already disabled user: %d", n)
	}
}

// TestAdminFromPortalFlag: admin comes from Portal's users[].admin flag and only while ACTIVE.
func TestAdminFromPortalFlag(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	admin, disabledAdmin, plain := uuid.New(), uuid.New(), uuid.New()
	adminRow := userRow(admin, "admin", "ACTIVE")
	adminRow["admin"] = true
	disabled := userRow(disabledAdmin, "gone", "DISABLED")
	disabled["admin"] = true
	in := snapshotInput{
		Users:           []map[string]any{adminRow, disabled, userRow(plain, "plain", "ACTIVE")},
		Roles:           []map[string]any{},
		RevokedSessions: []map[string]any{},
		MachineRoutes:   []map[string]any{},
	}
	p.serve(p.sign(t, 1, in))
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_users WHERE admin"); n != 1 {
		t.Fatalf("admin count %d, want 1", n)
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_users WHERE admin AND id = $1", admin); n != 1 {
		t.Fatalf("admin flag not applied to the active admin")
	}
}

// TestRejectsBadSignature: an envelope not signed by the Portal stream key is never applied.
func TestRejectsBadSignature(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	in := snapshotInput{Users: []map[string]any{userRow(uuid.New(), "mallory", "ACTIVE")}, Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{}}
	raw := p.sign(t, 1, in)
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env["signature"] = policy.EncodeBase64URL(make([]byte, 64))
	forged, _ := json.Marshal(env)
	p.serve(forged)
	if err := client.PollOnce(t.Context()); err == nil {
		t.Fatalf("unsigned envelope accepted")
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_users"); n != 0 {
		t.Fatalf("users applied from an unsigned envelope")
	}
}

// TestRejectsDigestMismatch: a validly signed body whose digest does not match is not applied.
func TestRejectsDigestMismatch(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	in := snapshotInput{Users: []map[string]any{userRow(uuid.New(), "carol", "ACTIVE")}, Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{}}
	raw := p.sign(t, 1, in)
	var env map[string]any
	_ = json.Unmarshal(raw, &env)
	env["digest"] = fmt.Sprintf("%064d", 0)
	bad, _ := json.Marshal(env)
	p.serve(bad)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	if err := client.PollOnce(t.Context()); err == nil {
		t.Fatalf("digest mismatch accepted")
	}
	if n := countWhere(t, st, "SELECT count(*) FROM directory_users"); n != 0 {
		t.Fatalf("users applied despite digest mismatch")
	}
}

var _ = store.IsNoRows

// TestRefreshesUnchangedProof: an unchanged directory gets a fresh Portal signature. Within proofRefreshAfter the poll
// names the stored generation and digest (a 204 is fine); after it, the poll asks for a full snapshot with no
// generation, so Portal re-signs it with a new issuedAt (PROTOCOL.md 12.1c).
func TestRefreshesUnchangedProof(t *testing.T) {
	st := storetest.Open(t)
	p := newPortal(t)
	in := snapshotInput{Users: []map[string]any{}, Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{}}
	p.serve(p.sign(t, 1, in))
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), func() time.Time { return now })
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.serve(nil)
	now = now.Add(30 * time.Second)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * time.Second)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	queries := append([]string(nil), p.queries...)
	p.mu.Unlock()
	if len(queries) != 3 {
		t.Fatalf("stream requests %d, want 3", len(queries))
	}
	if queries[0] != "generation=0&digest=" {
		t.Fatalf("first poll %q, want a full snapshot", queries[0])
	}
	if !strings.HasPrefix(queries[1], "generation=1&digest=") {
		t.Fatalf("poll within the refresh window %q, want the stored generation", queries[1])
	}
	if queries[2] != "generation=0&digest=" {
		t.Fatalf("poll after the refresh window %q, want a full snapshot", queries[2])
	}
}
