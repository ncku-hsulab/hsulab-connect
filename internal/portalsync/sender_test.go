package portalsync_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/portalsync"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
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

// refusedCount reads hsulab_connect_bridge_refused_total for one bridge path and code (0 when absent).
func refusedCount(path, code string) uint64 {
	return apimetrics.BridgeRefused.Value(strings.TrimPrefix(path, "/api/v1/connect-bridge/"), code)
}

// TestRefusedEntriesInA2xxAreDeliveredLoggedOnceAndCounted: Portal answers 200 with per-entry refusals. The batch counts as
// delivered (no retry, no gate), each refused entry is logged at WARN once per (key, code), and each one is counted.
func TestRefusedEntriesInA2xxAreDeliveredLoggedOnceAndCounted(t *testing.T) {
	st := storetest.Open(t)
	seedRoot(t, st)
	ctx := t.Context()
	answer := []byte(`{"stored":1,"refused":[` +
		`{"userId":"u-1","rootKeyId":"sha256:aa","code":"stale_generation"},` +
		`{"userId":"u-2","rootKeyId":"sha256:bb","code":"generation_conflict"}]}`)
	portal := &fakePortal{status: http.StatusOK, answer: answer}

	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	s := portalsync.NewSender(st, portal, log, nil)

	before := refusedCount(portalsync.ChainRootsPath, "stale_generation")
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
	if got := refusedCount(portalsync.ChainRootsPath, "stale_generation") - before; got != 2 {
		t.Fatalf("stale_generation counted %d times over two flushes, want 2", got)
	}
	if got := refusedCount(portalsync.ChainRootsPath, "generation_conflict"); got < 2 {
		t.Fatalf("generation_conflict counted %d times, want at least 2", got)
	}
}

// seedRoot stores the chain root of one member.
func seedRoot(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := st.Pool().Exec(t.Context(), `INSERT INTO user_device_keys (user_id, kind, public_key, label, chain_seq, link_envelope)
		VALUES (gen_random_uuid(), 'PASSKEY', 'root', 'Passkey', 0, '{}')`); err != nil {
		t.Fatal(err)
	}
}

// An empty revocation set tells Portal that nothing is revoked. Portal refuses an empty list of chain roots, so none is
// sent until the first root exists.
func TestNothingStoredSendsNoChainRoots(t *testing.T) {
	st := storetest.Open(t)
	portal := &fakePortal{status: http.StatusOK}
	if wait := portalsync.NewSender(st, portal, quiet, nil).Flush(t.Context()); wait != 0 {
		t.Fatalf("wait %v with nothing stored", wait)
	}
	if !slices.Equal(portal.paths, []string{portalsync.RevocationPath}) {
		t.Fatalf("posts %v with nothing stored, want the revocation set only", portal.paths)
	}
	seedRoot(t, st)
	portal.paths = nil
	portalsync.NewSender(st, portal, quiet, nil).Flush(t.Context())
	if !slices.Equal(portal.paths, []string{portalsync.RevocationPath, portalsync.ChainRootsPath}) {
		t.Fatalf("posts %v with a root stored, want both sets", portal.paths)
	}
}

// TestRefusedCredentialPausesAndRetries: a refused credential waits (the gate stays closed); a 400 is retried later,
// never dropped, so Portal converges once it accepts the body.
func TestRefusedCredentialPausesAndRetries(t *testing.T) {
	st := storetest.Open(t)
	seedRoot(t, st)
	ctx := t.Context()
	clock := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	portal := &fakePortal{status: http.StatusUnauthorized}
	s := portalsync.NewSender(st, portal, quiet, now)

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
	if wait := s.Flush(ctx); wait != 0 || len(portal.paths) != 4 {
		t.Fatalf("delivery after a 400 was not retried: wait %v posts %d", wait, len(portal.paths))
	}
}
