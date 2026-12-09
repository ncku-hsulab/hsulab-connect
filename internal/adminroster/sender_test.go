package adminroster_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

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
}

func (p *fakePortal) Post(_ context.Context, path string, body []byte) (notifybridge.Response, error) {
	p.paths = append(p.paths, path)
	p.bodies = append(p.bodies, body)
	return notifybridge.Response{Status: p.status}, nil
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
	if len(portal.paths) != 1 || portal.paths[0] != "/api/v1/connect-bridge/admin-roster" {
		t.Fatalf("posts %v", portal.paths)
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
	if len(portal.paths) != 0 {
		t.Fatal("a post was sent with no roster stored")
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
	if wait := s.Flush(ctx); wait != 0 || len(portal.paths) != 3 {
		t.Fatalf("delivery after a 400 was not retried: wait %v posts %d", wait, len(portal.paths))
	}
}
