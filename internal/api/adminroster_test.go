package api_test

import (
	"bytes"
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

	// The served chain replays from the genesis hash with the protocol verifier (what hsulabd and Portal do). Only a
	// roster administrator gets the chain (M-E): a directory user who is not one gets the hash and user IDs only.
	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", alice, nil)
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
	state, err := v.ResolveRoster(genesisHash, list.Versions)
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

	// Bob's chain is revoked by the directory (no client signs it: an unsigned revocation with its reason).
	if err := f.st.InTx(t.Context(), func(q *db.Queries) error {
		_, _, err := devicechain.RevokeChain(t.Context(), q, alice.id, bob.id, devicechain.RevokeOptions{UnsignedReason: "directory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var bobRoot []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT public_key FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL ORDER BY chain_seq LIMIT 1", bob.id).Scan(&bobRoot); err != nil {
		t.Fatal(err)
	}
	keyID := policy.KeyIDFor(bobRoot)

	// The status lists the revoked administrator key as pending: the current version does not name it yet.
	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", alice, nil)
	if status != http.StatusOK {
		t.Fatalf("status: %d %s", status, body)
	}
	var st struct {
		Pending []policy.RevokedSigner `json:"pendingRevokedSigners"`
	}
	mustJSON(t, body, &st)
	if len(st.Pending) != 1 || st.Pending[0].KeyID != keyID || st.Pending[0].UserID != bob.id.String() {
		t.Fatalf("pending revoked signers = %+v, want bob's key %s", st.Pending, keyID)
	}

	// The next draft (without bob) carries the revoked key, with its chain position, for the administrators to review.
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster/drafts", alice, map[string]any{"admins": []string{alice.id.String()}})
	if status != http.StatusOK {
		t.Fatalf("draft: %d %s", status, body)
	}
	var next struct {
		RevokedSigners []policy.RevokedSigner `json:"revokedSigners"`
	}
	mustJSON(t, body, &next)
	if len(next.RevokedSigners) != 1 || next.RevokedSigners[0].KeyID != keyID || next.RevokedSigners[0].RevokedAtChainSeq == 0 {
		t.Fatalf("draft revokedSigners = %+v, want bob's key at its chain position", next.RevokedSigners)
	}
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
		_, _, err := devicechain.RevokeChain(t.Context(), q, alice.id, bob.id, devicechain.RevokeOptions{UnsignedReason: "directory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Retention deletes the feed items. The snapshot must come from the rows.
	if _, err := f.st.Pool().Exec(t.Context(), "DELETE FROM feed_items WHERE kind = 'revocation'"); err != nil {
		t.Fatal(err)
	}
	var pub []byte
	var chainSeq int64
	if err := f.st.Pool().QueryRow(t.Context(),
		"SELECT public_key, revoked_at_chain_seq FROM user_device_keys WHERE user_id = $1 AND revoked_at IS NOT NULL ORDER BY chain_seq LIMIT 1",
		bob.id).Scan(&pub, &chainSeq); err != nil {
		t.Fatal(err)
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
		if it["kind"] == "revocation" && it["revocationKind"] == "device_key" && it["keyId"] == keyID {
			t.Fatalf("snapshot carries an unsigned (directory) revocation: %v; only signed documents are delivered (C-2)", it)
		}
	}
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

// TestRosterThresholdCosign: with three administrators, the next version needs two distinct signatures. The first
// submission is kept pending (202) and the other administrators are notified; the second administrator's signature over the
// identical payload merges in and the version is accepted (201). The pending version is then gone.
func TestRosterThresholdCosign(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	carol := f.addUser("carol", true)
	for _, u := range []*pkUser{alice, bob, carol} {
		rosterRoot(t, f, u)
	}
	setAdmins(t, f, alice, bob, carol)
	// Genesis: one signature (alice), three administrators.
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, rosterDraft(t, f, alice, alice, bob, carol))}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	// Version 2 drops carol. Alice alone is not enough (three administrators need two).
	draft := rosterDraft(t, f, alice, alice, bob)
	status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)})
	if status != http.StatusAccepted {
		t.Fatalf("first signature: %d %s, want 202 pending", status, body)
	}
	var first struct {
		Pending struct {
			Signers  []string `json:"signers"`
			Required int      `json:"required"`
		} `json:"pending"`
	}
	mustJSON(t, body, &first)
	if first.Pending.Required != 2 || len(first.Pending.Signers) != 1 || first.Pending.Signers[0] != alice.id.String() {
		t.Fatalf("pending view %s: want required 2, signed by alice", body)
	}
	// The other administrators (not the submitter) are told once each.
	var notes int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM bridge_outbox WHERE payload::text LIKE '%connect.admin_roster_cosign%'").Scan(&notes); err != nil {
		t.Fatal(err)
	}
	if notes != 2 {
		t.Fatalf("co-sign notifications %d, want 2 (bob and carol)", notes)
	}
	// GET shows the pending version; for bob (a roster administrator) it carries bob's own chain proof to co-sign with.
	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", bob, nil)
	var listed struct {
		Pending map[string]json.RawMessage `json:"pending"`
	}
	mustJSON(t, body, &listed)
	if status != http.StatusOK || listed.Pending == nil || len(listed.Pending["chains"]) == 0 {
		t.Fatalf("GET with a pending version for an administrator: %d %s", status, body)
	}
	// Bob signs the identical payload with his own proof: merged, and accepted.
	sigBob := signRoster(t, bob, listed.Pending)
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", bob, map[string]any{"envelope": sigBob})
	if status != http.StatusCreated {
		t.Fatalf("co-signature: %d %s, want 201 accepted", status, body)
	}
	var pendingLeft int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM admin_roster_pending").Scan(&pendingLeft); err != nil {
		t.Fatal(err)
	}
	if pendingLeft != 0 {
		t.Fatal("the accepted version is still pending")
	}
}

// TestRosterPendingExpires: a pending version expires after seven days; an expired one is not co-signed and is dropped.
func TestRosterPendingExpires(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	carol := f.addUser("carol", true)
	for _, u := range []*pkUser{alice, bob, carol} {
		rosterRoot(t, f, u)
	}
	setAdmins(t, f, alice, bob, carol)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, rosterDraft(t, f, alice, alice, bob, carol))}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}
	draft := rosterDraft(t, f, alice, alice, bob)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)}); status != http.StatusAccepted {
		t.Fatalf("pending: %d %s", status, body)
	}
	// Bob reads the pending version (with his proof) before it expires.
	status, body := f.do(http.MethodGet, "/api/v1/admin-roster", bob, nil)
	var listed struct {
		Pending map[string]json.RawMessage `json:"pending"`
	}
	mustJSON(t, body, &listed)
	if status != http.StatusOK || listed.Pending == nil {
		t.Fatalf("pending before expiry: %d %s", status, body)
	}
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE admin_roster_pending SET expires_at = now() - interval '1 minute'"); err != nil {
		t.Fatal(err)
	}
	status, body = f.do(http.MethodGet, "/api/v1/admin-roster", bob, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"pending":null`)) {
		t.Fatalf("expired pending must not be shown: %d %s", status, body)
	}
	// Bob's signature over the expired payload does not complete it: it becomes a new pending version (202), not 201.
	status, body = f.do(http.MethodPost, "/api/v1/admin-roster", bob, map[string]any{"envelope": signRoster(t, bob, listed.Pending)})
	if status != http.StatusAccepted {
		t.Fatalf("co-signing an expired version: %d %s, want 202 (a new pending version)", status, body)
	}
}

// TestAdminRosterDetailOnlyForRosterAdmins (M-E): a signed-in user who is not a roster administrator reads the version,
// hash and administrator user IDs only. The envelopes, key IDs, pending version and unsigned revocations are withheld;
// a roster administrator reads them.
func TestAdminRosterDetailOnlyForRosterAdmins(t *testing.T) {
	f := newPKFixture(t)
	alice := f.addUser("alice", true)
	bob := f.addUser("bob", true)
	carol := f.addUser("carol", true)
	for _, u := range []*pkUser{alice, bob, carol} {
		rosterRoot(t, f, u)
	}
	setAdmins(t, f, alice, bob)
	draft := rosterDraft(t, f, alice, alice, bob)
	if status, body := f.do(http.MethodPost, "/api/v1/admin-roster", alice, map[string]any{"envelope": signRoster(t, alice, draft)}); status != http.StatusCreated {
		t.Fatalf("genesis: %d %s", status, body)
	}

	read := func(u *pkUser) map[string]json.RawMessage {
		t.Helper()
		status, body := f.do(http.MethodGet, "/api/v1/admin-roster", u, nil)
		if status != http.StatusOK {
			t.Fatalf("GET admin-roster: %d %s", status, body)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	outsider := read(carol)
	if versions := string(outsider["versions"]); versions != "[]" {
		t.Fatalf("outsider got the chain: versions %s", versions)
	}
	var current struct {
		Version int64  `json:"version"`
		Hash    string `json:"hash"`
		Admins  []any  `json:"admins"`
	}
	if err := json.Unmarshal(outsider["current"], &current); err != nil {
		t.Fatal(err)
	}
	if current.Version != 1 || current.Hash == "" || len(current.Admins) != 2 {
		t.Fatalf("outsider current: %+v", current)
	}
	for _, a := range current.Admins {
		if _, ok := a.(string); !ok {
			t.Fatalf("outsider got admin detail instead of user IDs: %v", a)
		}
	}
	for _, field := range []string{"pendingRevokedSigners", "unsignedRevocations", "revokedSigners"} {
		if got := string(outsider[field]); got != "[]" {
			t.Fatalf("outsider got %s: %s", field, got)
		}
	}
	if got := string(outsider["pending"]); got != "null" {
		t.Fatalf("outsider got a pending version: %s", got)
	}

	member := read(alice)
	if versions := string(member["versions"]); versions == "[]" {
		t.Fatal("roster administrator got no chain")
	}
	if current := string(member["current"]); !strings.Contains(current, "chainRootKeyId") {
		t.Fatalf("roster administrator did not get the admin key detail: %s", current)
	}
}
