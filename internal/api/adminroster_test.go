package api_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// rosterRoot gives u a passkey chain root through the API (as the passkey setup does).
func rosterRoot(t *testing.T, f *pkFixture, u *pkUser) {
	t.Helper()
	ts := policy.NewTimestamp(time.Now())
	doc, err := jcs.Marshal(policy.ChainRootDoc{
		Type: policy.TypeChainRoot, UserID: u.id.String(), CredentialID: policy.EncodeBase64URL(u.passkey.credID),
		PublicKey: policy.EncodeBase64URL(u.passkey.cose), IssuedAt: &ts,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := policy.Envelope{Payload: policy.EncodeBase64URL(doc), Signatures: []policy.Signature{u.passkey.assert(t, doc, 0, "", "")}}
	status, body := f.do(http.MethodPost, "/api/v1/device-keys", u, map[string]any{"chainRoot": signed})
	if status != http.StatusCreated {
		t.Fatalf("chain root for %s: status %d: %s", u.name, status, body)
	}
}

// setAdmins marks users as Portal administrators in the directory mirror.
func setAdmins(t *testing.T, f *pkFixture, users ...*pkUser) {
	t.Helper()
	for _, u := range users {
		if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = true WHERE id = $1", u.id); err != nil {
			t.Fatal(err)
		}
	}
}

// rosterDraft asks for the next version naming ids, as caller u.
func rosterDraft(t *testing.T, f *pkFixture, u *pkUser, ids ...*pkUser) map[string]json.RawMessage {
	t.Helper()
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, id.id.String())
	}
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster/drafts", u, map[string]any{"admins": names})
	if status != http.StatusOK {
		t.Fatalf("draft: status %d: %s", status, body)
	}
	var out map[string]json.RawMessage
	mustJSON(t, body, &out)
	return out
}

// signRoster signs a draft with the caller's passkey and returns the envelope the submit endpoint takes.
func signRoster(t *testing.T, u *pkUser, draft map[string]json.RawMessage) map[string]any {
	t.Helper()
	var payload string
	mustJSON(t, draft["payload"], &payload)
	raw, err := policy.DecodeBase64URL(payload)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{"payload": payload, "signatures": []policy.Signature{u.passkey.assert(t, raw, 0, "", "")}}
	if chains, ok := draft["chains"]; ok {
		env["chains"] = chains
	}
	return env
}

// TestAdminRosterGenesisAndNextVersion walks the whole path: an empty roster, the genesis (the directory's
// administrators, signed by one of them), a next version that adds an administrator, a stale resubmission, a non-administrator
// refusal, and finally the served chain replayed with the protocol verifier from the genesis hash.
func TestAdminRosterGenesisAndNextVersion(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	carol := f.addUser("carol", true)
	dave := f.addUser("dave", false)
	for _, u := range []*pkUser{alice, bob, carol} {
		rosterRoot(t, f, u)
	}
	setAdmins(t, f, alice, bob)

	// Before the genesis: an empty roster, readable by any signed-in user.
	status, body := f.do(http.MethodGet, "/api/v1/admin-roster", dave, nil)
	if status != http.StatusOK {
		t.Fatalf("GET before genesis: %d %s", status, body)
	}
	var empty map[string]json.RawMessage
	mustJSON(t, body, &empty)
	if string(empty["versions"]) != "[]" || string(empty["current"]) != "null" {
		t.Fatalf("empty roster: %s", body)
	}

	// The genesis names exactly the directory's administrators and is signed by one of them.
	draft := rosterDraft(t, f, alice, alice, bob)
	var version int
	mustJSON(t, draft["version"], &version)
	if version != 1 || string(draft["prevHash"]) != `""` || draft["chains"] == nil {
		t.Fatalf("genesis draft: %s", mustMarshal(t, draft))
	}
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusCreated {
		t.Fatalf("submit genesis: %d %s", status, body)
	}
	if n := countAudit(t, f, "admin_roster.accepted"); n != 1 {
		t.Fatalf("audit events for the genesis: %d", n)
	}

	// Refusals of the next version: a non-administrator cannot submit; a stale version is a conflict.
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", dave, map[string]any{"admins": []string{dave.id.String()}})
	f.expectCode(status, body, http.StatusForbidden, "admin_required")

	// Version 2 adds carol and keeps alice and bob; alice (a current administrator) signs it.
	setAdmins(t, f, carol)
	draft = rosterDraft(t, f, alice, alice, bob, carol)
	if draft["chains"] == nil {
		t.Fatal("the signing administrator's chain proof is missing from the draft")
	}
	env2 := signRoster(t, alice, draft)
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": env2})
	if status != http.StatusCreated {
		t.Fatalf("submit version 2: %d %s", status, body)
	}
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": env2})
	f.expectCode(status, body, http.StatusConflict, "roster_version_conflict")

	// The served chain replays from the genesis hash with the protocol verifier (what hsulabd and Portal do).
	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", dave, nil)
	if status != http.StatusOK {
		t.Fatalf("GET: %d %s", status, body)
	}
	var list struct {
		Versions []policy.Envelope `json:"versions"`
		Current  struct {
			Version uint64               `json:"version"`
			Hash    string               `json:"hash"`
			Admins  []policy.SignerChain `json:"admins"`
		} `json:"current"`
	}
	mustJSON(t, body, &list)
	if len(list.Versions) != 2 || list.Current.Version != 2 || len(list.Current.Admins) != 3 {
		t.Fatalf("roster GET: %s", body)
	}
	genesisHash, err := policy.RosterHash(list.Versions[0])
	if err != nil {
		t.Fatal(err)
	}
	v := policy.Verifier{RPID: passkeyTestRPID, Origins: []string{testPortal}, Now: time.Now}
	state, err := v.VerifyRosterChain(genesisHash, list.Versions, nil, nil, time.Now())
	if err != nil {
		t.Fatalf("served chain does not verify: %v", err)
	}
	if state.Version != 2 || state.Hash != list.Current.Hash {
		t.Fatalf("replayed state %+v", state)
	}
}

// TestAdminRosterDraftRefusals: the genesis must name exactly the directory's administrators, every administrator needs
// an active chain, and a non-administrator gets no draft.
func TestAdminRosterDraftRefusals(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	rosterRoot(t, f, alice)
	rosterRoot(t, f, bob)
	setAdmins(t, f, alice, bob)

	// Bob is an administrator, but the genesis names only alice.
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "roster_genesis_mismatch")

	// An administrator without a chain blocks the draft and is named.
	erin := f.addUser("erin", false)
	setAdmins(t, f, erin)
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String(), bob.id.String(), erin.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "admin_has_no_chain")
	var problem struct {
		UserIDs []string `json:"userIds"`
	}
	mustJSON(t, body, &problem)
	if len(problem.UserIDs) != 1 || problem.UserIDs[0] != erin.id.String() {
		t.Fatalf("admin_has_no_chain should name erin: %s", body)
	}

	// The same set of administrators, asked for as a non-administrator, is refused before anything else.
	carol := f.addUser("carol", true)
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", carol, map[string]any{"admins": []string{alice.id.String()}})
	f.expectCode(status, body, http.StatusForbidden, "admin_required")
}

// TestAdminRosterDraftRefusesCLIRoot: an administrator whose chain root is a CLI device key cannot be named (M3); the
// roster is signed by Passkeys only.
func TestAdminRosterDraftRefusesCLIRoot(t *testing.T) {
	f := newPKFixture(t)
	frank := f.addUser("frank", false)
	cliRootedChain(t, f, frank)
	setAdmins(t, f, frank)

	status, body := f.do(http.MethodPost, "/api/v1/admin-roster/drafts", frank, map[string]any{"admins": []string{frank.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "admin_root_not_passkey")
	var problem struct {
		UserIDs []string `json:"userIds"`
	}
	mustJSON(t, body, &problem)
	if len(problem.UserIDs) != 1 || problem.UserIDs[0] != frank.id.String() {
		t.Fatalf("admin_root_not_passkey should name frank: %s", body)
	}
}

// TestAdminRosterRootMustBeListedByPortal: a Passkey root that Portal's directory does not list (H3) is refused.
func TestAdminRosterRootMustBeListedByPortal(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	rosterRoot(t, f, alice)
	setAdmins(t, f, alice)
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET passkey_key_ids = '{}' WHERE id = $1", alice.id); err != nil {
		t.Fatal(err)
	}
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "admin_root_not_in_portal")
}

// TestAdminRosterGenesisPin: with a pinned genesis (M4), a different genesis is refused with roster_pin_mismatch.
func TestAdminRosterGenesisPin(t *testing.T) {
	f := newPKFixtureOpts(t, func(c *api.Config) { c.RosterGenesis = "sha256-pinned-elsewhere" })
	alice := f.addUser("alice", true)
	rosterRoot(t, f, alice)
	setAdmins(t, f, alice)
	draft := rosterDraft(t, f, alice, alice)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	f.expectCode(status, body, http.StatusUnprocessableEntity, "roster_pin_mismatch")
}

// TestAdminRosterRevocationPosition: a device-key revocation records the roster version current at that moment. The
// position is in the stored row, in the relay feed item, and in GET /admin-roster (revoked, chainRevoked); the
// genesis is announced on the feed for hsulabd.
func TestAdminRosterRevocationPosition(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	rosterRoot(t, f, alice)
	rosterRoot(t, f, bob)
	setAdmins(t, f, alice, bob)
	draft := rosterDraft(t, f, alice, alice, bob)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	if n := countFeed(t, f, "admin_roster"); n != 1 {
		t.Fatalf("admin_roster feed items after the genesis: %d", n)
	}

	// Revoke bob's chain (as a chain reset or a removed user would) while version 1 is current.
	if err := f.st.InTx(t.Context(), func(q *db.Queries) error {
		_, _, err := devicechain.RevokeChain(t.Context(), q, alice.id, bob.id, devicechain.RevokeOptions{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var position int64
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT max(revoked_at_roster_version) FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL", bob.id).Scan(&position); err != nil {
		t.Fatal(err)
	}
	if position != 1 {
		t.Fatalf("revoked_at_roster_version = %d, want 1", position)
	}
	var payload []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT payload FROM feed_items WHERE kind = 'revocation' ORDER BY seq DESC LIMIT 1").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var item struct {
		RosterVersion uint64 `json:"rosterVersion"`
	}
	mustJSON(t, payload, &item)
	if item.RosterVersion != 1 {
		t.Fatalf("revocation feed item rosterVersion %d, want 1", item.RosterVersion)
	}

	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", alice, nil)
	if status != http.StatusOK {
		t.Fatalf("GET: %d %s", status, body)
	}
	var got struct {
		Revoked []struct {
			KeyID         string
			RosterVersion uint64
		} `json:"revoked"`
		ChainRevoked []struct {
			KeyID             string
			RevokedAtChainSeq uint64
			RevokedAtHeadHash string
		} `json:"chainRevoked"`
	}
	mustJSON(t, body, &got)
	if len(got.Revoked) == 0 || got.Revoked[0].RosterVersion != 1 || len(got.ChainRevoked) != len(got.Revoked) {
		t.Fatalf("GET revocations: %s", body)
	}
}

// countFeed counts feed items of one kind.
func countFeed(t *testing.T, f *pkFixture, kind string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM feed_items WHERE kind = $1", kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// countAudit counts audit rows of one action.
func countAudit(t *testing.T, f *pkFixture, action string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = $1", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAdminRosterLaterDraftRefusals: a version that names the current administrators again is refused as unchanged, and
// one that names a user who is not an active administrator is refused as invalid.
func TestAdminRosterLaterDraftRefusals(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	rosterRoot(t, f, alice)
	rosterRoot(t, f, bob)
	setAdmins(t, f, alice, bob)
	draft := rosterDraft(t, f, alice, alice, bob)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}

	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String(), bob.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "roster_unchanged")

	// Bob is disabled in the directory: the next version may not name him.
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET status = 'DISABLED' WHERE id = $1", bob.id); err != nil {
		t.Fatal(err)
	}
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String(), bob.id.String()}})
	f.expectCode(status, body, http.StatusConflict, "roster_admin_invalid")
}

// TestSnapshotKeepsDeviceRevocationAfterFeedRetention: a revoked device key stays in the snapshot with its chain and
// roster positions after retention has deleted the revocation feed items, so a relay that boots later still learns it.
func TestSnapshotKeepsDeviceRevocationAfterFeedRetention(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	rosterRoot(t, f, alice)
	rosterRoot(t, f, bob)
	setAdmins(t, f, alice, bob)
	draft := rosterDraft(t, f, alice, alice, bob)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	if err := f.st.InTx(t.Context(), func(q *db.Queries) error {
		_, _, err := devicechain.RevokeChain(t.Context(), q, alice.id, bob.id, devicechain.RevokeOptions{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Retention deletes the feed items. The snapshot must come from the rows.
	if _, err := f.st.Pool().Exec(t.Context(), "DELETE FROM feed_items WHERE kind = 'revocation'"); err != nil {
		t.Fatal(err)
	}
	var pub []byte
	var chainSeq, rosterVersion int64
	if err := f.st.Pool().QueryRow(t.Context(),
		"SELECT public_key, revoked_at_chain_seq, revoked_at_roster_version FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL ORDER BY chain_seq LIMIT 1",
		bob.id).Scan(&pub, &chainSeq, &rosterVersion); err != nil {
		t.Fatal(err)
	}
	if rosterVersion != 1 {
		t.Fatalf("revoked_at_roster_version = %d, want 1", rosterVersion)
	}

	srv := httptest.NewServer(internalfeed.Handler(f.st, slog.Default()))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/internal/snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	keyID := policy.KeyIDFor(pub)
	for _, it := range doc.Items {
		if it["kind"] != "revocation" || it["revocationKind"] != "device_key" || it["keyId"] != keyID {
			continue
		}
		if it["rosterVersion"] != float64(rosterVersion) || it["revokedAtChainSeq"] != float64(chainSeq) {
			t.Fatalf("snapshot revocation positions = %v, want chainSeq %d rosterVersion %d", it, chainSeq, rosterVersion)
		}
		if head, _ := it["revokedAtHeadHash"].(string); head == "" {
			t.Fatalf("snapshot revocation has no head hash: %v", it)
		}
		return
	}
	t.Fatalf("snapshot has no device_key revocation for %s after the feed items were deleted", keyID)
}

// TestAdminRosterFailsClosedWhenStoredChainDoesNotVerify: a stored version that does not verify refuses roster drafts with
// 503 admin_roster_unverified, instead of only being logged at startup (H5).
func TestAdminRosterFailsClosedWhenStoredChainDoesNotVerify(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	rosterRoot(t, f, alice)
	setAdmins(t, f, alice)
	draft := rosterDraft(t, f, alice, alice)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	// A version that does not decode is stored behind the good one (the append-only trigger allows inserts).
	if _, err := f.st.Pool().Exec(t.Context(),
		"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES (2, 'corrupt', '\\x7b7d', now(), $1)", alice.id); err != nil {
		t.Fatal(err)
	}
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String()}})
	if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "admin_roster_unverified") {
		t.Fatalf("draft over an unverified chain: %d %s, want 503 admin_roster_unverified", status, body)
	}
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "admin_roster_unverified") {
		t.Fatalf("submit over an unverified chain: %d %s, want 503 admin_roster_unverified", status, body)
	}
}

// TestAdminRosterRefusesStaleIssuedAt: a version whose issuedAt is more than 2 minutes old at acceptance is refused, because
// the protocol no longer checks the clock when a stored chain is replayed (H5, roster freshness).
func TestAdminRosterRefusesStaleIssuedAt(t *testing.T) {
	clock := time.Now()
	f := newPKFixtureOpts(t, func(c *api.Config) { c.Now = func() time.Time { return clock } })
	alice := f.addUser("alice", true)
	rosterRoot(t, f, alice)
	setAdmins(t, f, alice)
	draft := rosterDraft(t, f, alice, alice)
	clock = clock.Add(3 * time.Minute)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "issued_at_not_recent") {
		t.Fatalf("stale roster: %d %s, want 422 issued_at_not_recent", status, body)
	}
}
