package adminroster_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakePortal records the posts and answers with the next status.
type fakePortal struct {
	paths  []string
	bodies [][]byte
	status int
	// answer is the response body returned with the status (for a 2xx with refused entries).
	answer []byte
}

func (p *fakePortal) Post(_ context.Context, path string, body []byte) (notifybridge.Response, error) {
	p.paths = append(p.paths, path)
	p.bodies = append(p.bodies, body)
	return notifybridge.Response{Status: p.status, Body: p.answer}, nil
}

// refusedCount reads hsulab_connect_portal_refused_total for one path and code from the metrics text (0 when absent).
func refusedCount(t *testing.T, path, code string) uint64 {
	t.Helper()
	prefix := fmt.Sprintf(`hsulab_connect_portal_refused_total{path=%q,code=%q} `, path, code)
	for _, line := range strings.Split(adminroster.PortalRefusalMetrics(), "\n") {
		if strings.HasPrefix(line, prefix) {
			n, err := strconv.ParseUint(strings.TrimPrefix(line, prefix), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	return 0
}

// TestRefusedEntriesInA2xxAreDeliveredLoggedOnceAndCounted: Portal answers 200 with per-entry refusals. The batch counts as
// delivered (no retry, no gate), each refused entry is logged at WARN once per (key, code), and each one is counted.
func TestRefusedEntriesInA2xxAreDeliveredLoggedOnceAndCounted(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	answer := []byte(`{"stored":1,"refused":[` +
		`{"userId":"u-1","rootKeyId":"sha256:aa","code":"stale_generation"},` +
		`{"userId":"u-2","rootKeyId":"sha256:bb","code":"generation_conflict"}]}`)
	portal := &fakePortal{status: http.StatusOK, answer: answer}

	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	s := adminroster.NewSender(st, portal, log, nil)

	before := refusedCount(t, adminroster.ChainRootsPath, "stale_generation")
	if wait := s.Flush(ctx); wait != 0 {
		t.Fatalf("a 2xx with refused entries must not gate the sender: wait %v", wait)
	}
	if wait := s.Flush(ctx); wait != 0 {
		t.Fatalf("second flush gated: wait %v", wait)
	}
	if n := strings.Count(logs.String(), `"portal refused a chain roots entry"`); n != 2 {
		t.Fatalf("each refused entry is logged once per (key, code): %d warnings for 2 entries over 2 flushes\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), `"level":"WARN"`) {
		t.Fatalf("refusals are not logged at WARN: %s", logs.String())
	}
	if got := refusedCount(t, adminroster.ChainRootsPath, "stale_generation") - before; got != 2 {
		t.Fatalf("stale_generation counted %d times over two flushes, want 2", got)
	}
	if got := refusedCount(t, adminroster.ChainRootsPath, "generation_conflict"); got < 2 {
		t.Fatalf("generation_conflict counted %d times, want at least 2", got)
	}
	if !strings.Contains(adminroster.PortalRefusalMetrics(), "# TYPE hsulab_connect_portal_refused_total counter") {
		t.Fatal("metric type line missing")
	}
}

func TestFlushSendsWholeChainAscending(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	env1 := []byte(`{"payload":"e30","signatures":[]}`)
	env2 := []byte(`{"payload":"e31","signatures":[]}`)
	// Insert out of order: the body must still be ascending.
	for _, row := range []struct {
		version int
		hash    string
		env     []byte
	}{{2, "hash-2", env2}, {1, "hash-1", env1}} {
		if _, err := st.Pool().Exec(ctx,
			"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES ($1, $2, $3, now(), $4)",
			row.version, row.hash, row.env, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}
	portal := &fakePortal{status: http.StatusOK}
	s := adminroster.NewSender(st, portal, quiet, nil)
	if wait := s.Flush(ctx); wait != 0 {
		t.Fatalf("wait %v after a delivered chain", wait)
	}
	if len(portal.paths) != 3 || portal.paths[0] != "/api/v1/connect-bridge/admin-roster" || portal.paths[1] != adminroster.RevocationPath || portal.paths[2] != adminroster.ChainRootsPath {
		t.Fatalf("posts %v", portal.paths)
	}
	var rev adminroster.RevocationBody
	if err := json.Unmarshal(portal.bodies[1], &rev); err != nil || rev.Revocations == nil || len(rev.Revocations) != 0 {
		t.Fatalf("no revocations stored: the body is the full (empty) set: %s", portal.bodies[1])
	}
	var body struct {
		Versions []json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(portal.bodies[0], &body); err != nil {
		t.Fatal(err)
	}
	// The body carries the versions only: the roster is self-contained (protocol v0.9).
	if strings.Contains(string(portal.bodies[0]), "rosterRevokedAt") || strings.Contains(string(portal.bodies[0]), "chainRevoked") {
		t.Fatalf("the body must carry versions only: %s", portal.bodies[0])
	}
	if len(body.Versions) != 2 || string(body.Versions[0]) != string(env1) || string(body.Versions[1]) != string(env2) {
		t.Fatalf("body versions %s", portal.bodies[0])
	}
}

func TestNothingStoredSendsNothing(t *testing.T) {
	st := storetest.Open(t)
	portal := &fakePortal{status: http.StatusOK}
	if wait := adminroster.NewSender(st, portal, quiet, nil).Flush(t.Context()); wait != 0 {
		t.Fatalf("wait %v with no roster", wait)
	}
	// With nothing stored the revocation body is still the full set: an empty one. Portal treats the set as authoritative.
	if len(portal.paths) != 2 || portal.paths[0] != adminroster.RevocationPath || portal.paths[1] != adminroster.ChainRootsPath {
		t.Fatalf("posts %v with no roster stored, want the revocation and chain-root sets", portal.paths)
	}
}

// TestRefusedCredentialPausesAndRetries: a refused credential waits (the gate stays closed); a 400 is retried later,
// never dropped, so Portal converges once it accepts the body.
func TestRefusedCredentialPausesAndRetries(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	if _, err := st.Pool().Exec(ctx,
		"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES (1, 'h1', '{\"payload\":\"e30\",\"signatures\":[]}', now(), $1)",
		uuid.New()); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	portal := &fakePortal{status: http.StatusUnauthorized}
	s := adminroster.NewSender(st, portal, quiet, now)

	if wait := s.Flush(ctx); wait != 10*time.Minute {
		t.Fatalf("a refused credential should pause for ten minutes, got %v", wait)
	}
	s.Flush(ctx)
	if len(portal.paths) != 1 {
		t.Fatalf("gate open during the pause: %d posts", len(portal.paths))
	}

	clock = clock.Add(20 * time.Minute)
	portal.status = http.StatusBadRequest
	s.Flush(ctx)
	if len(portal.paths) != 2 {
		t.Fatalf("no retry after the pause: %d posts", len(portal.paths))
	}
	clock = clock.Add(2 * time.Minute)
	portal.status = http.StatusOK
	if wait := s.Flush(ctx); wait != 0 || len(portal.paths) != 5 {
		t.Fatalf("delivery after a 400 was not retried: wait %v posts %d", wait, len(portal.paths))
	}
}

// TestSenderNeverPushesAnUnverifiableChain (M-4): with a trust gate, a stored chain that does not verify is not pushed. The
// revocation set still goes out (each of its documents is verified on its own).
func TestSenderNeverPushesAnUnverifiableChain(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	if _, err := st.Pool().Exec(ctx,
		"INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id) VALUES (1, 'h1', '{\"payload\":\"e30\",\"signatures\":[]}', now(), $1)",
		uuid.New()); err != nil {
		t.Fatal(err)
	}
	portal := &fakePortal{status: http.StatusOK}
	trust := &adminroster.Trust{V: policy.Verifier{RPID: "lab.example", Origins: []string{"https://lab.example"}, Now: time.Now}, Pin: "pinned", Log: quiet}
	adminroster.NewSender(st, portal, quiet, nil).WithTrust(trust).Flush(ctx)
	for _, p := range portal.paths {
		if p == adminroster.Path {
			t.Fatalf("an unverifiable roster chain was pushed: %v", portal.paths)
		}
	}
	if len(portal.paths) != 2 || portal.paths[0] != adminroster.RevocationPath || portal.paths[1] != adminroster.ChainRootsPath {
		t.Fatalf("posts %v, want the revocation and chain-root sets only", portal.paths)
	}
}
