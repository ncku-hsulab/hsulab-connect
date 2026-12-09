package notifybridge_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// insertMachine adds a machine owned by owner.
func insertMachine(t *testing.T, st *store.Store, name string, owner uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	sum := sha256.Sum256([]byte(name))
	if _, err := st.Pool().Exec(context.Background(),
		"INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint) VALUES ($1, $2, 'PERSONAL', $3, $4, $5)",
		id, name, owner, sum[:], hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	return id
}

func insertGrant(t *testing.T, st *store.Store, machine, user uuid.UUID, perms []string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := st.Pool().Exec(context.Background(),
		"INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version) VALUES ($1, $2, $3, $4, 1)",
		id, machine, user, perms); err != nil {
		t.Fatal(err)
	}
	return id
}

func exec(t *testing.T, st *store.Store, sql string, args ...any) {
	t.Helper()
	if _, err := st.Pool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// pendingChange is one machine_change outbox row, decoded.
type pendingChange struct {
	MachineID uuid.UUID
	Kinds     []string    `json:"kinds"`
	UserIDs   []uuid.UUID `json:"userIds"`
	RoleIDs   []uuid.UUID `json:"roleIds"`
}

func pending(t *testing.T, st *store.Store) map[uuid.UUID]pendingChange {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		`SELECT machine_id, payload FROM bridge_outbox WHERE channel = 'machine_change' AND done_at IS NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]pendingChange{}
	for rows.Next() {
		var c pendingChange
		var raw []byte
		if err := rows.Scan(&c.MachineID, &raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		out[c.MachineID] = c
	}
	return out
}

// due makes every pending machine change due now (a change is due 300 ms after it is first noted).
func due(t *testing.T, st *store.Store) {
	exec(t, st, "UPDATE bridge_outbox SET next_attempt_at = now() WHERE channel = 'machine_change'")
}

func clearChanges(t *testing.T, st *store.Store) {
	exec(t, st, "DELETE FROM bridge_outbox WHERE channel = 'machine_change'")
}

// TestTriggersNoteChanges: real changes of what pages show are noted once per machine with merged kinds; writes
// that change nothing a page shows are not; grantees and requesters are noted with the change.
func TestTriggersNoteChanges(t *testing.T) {
	st := storetest.Open(t)
	owner, friend, asker := uuid.New(), uuid.New(), uuid.New()
	m := insertMachine(t, st, "gpu-1", owner)
	if len(pending(t, st)) != 0 {
		t.Fatal("an insert alone is not a change (the enrollment flow reads the machine itself)")
	}

	exec(t, st, "UPDATE machines SET online = true, transport = 'quic' WHERE id = $1", m)
	exec(t, st, "UPDATE machines SET daemon_version = '0.2.0' WHERE id = $1", m)
	exec(t, st, "UPDATE machines SET policy_version = 1, policy_envelope = '\\x7b7d' WHERE id = $1", m)
	got := pending(t, st)
	if len(got) != 1 || !slices.Equal(got[m].Kinds, []string{"policy", "state"}) {
		t.Fatalf("merged kinds: %+v", got)
	}

	clearChanges(t, st)
	exec(t, st, "UPDATE machines SET updated_at = now() + interval '1 minute' WHERE id = $1", m)
	if len(pending(t, st)) != 0 {
		t.Fatal("updated_at alone is not a change")
	}

	g := insertGrant(t, st, m, friend, []string{"VIEW", "SSH"})
	exec(t, st, "INSERT INTO machine_services (machine_id, name, protocol, port) VALUES ($1, 'ssh', 'TCP', 22)", m)
	got = pending(t, st)
	if !slices.Equal(got[m].Kinds, []string{"access", "services"}) || !slices.Contains(got[m].UserIDs, friend) {
		t.Fatalf("grant and service: %+v", got[m])
	}

	clearChanges(t, st)
	exec(t, st, "UPDATE machine_grants SET revoked_at = now(), revoked_by_id = $2 WHERE id = $1", g, owner)
	if got := pending(t, st)[m]; !slices.Contains(got.UserIDs, friend) || !slices.Equal(got.Kinds, []string{"access"}) {
		t.Fatalf("revoked grant names the former grantee: %+v", got)
	}

	clearChanges(t, st)
	// Retention deletes a grant that had already ended: nothing a page shows changes.
	exec(t, st, "DELETE FROM machine_grants WHERE id = $1", g)
	if len(pending(t, st)) != 0 {
		t.Fatal("retention of an ended grant is not a change")
	}

	key := uuid.New()
	exec(t, st, "INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq) VALUES ($1, $2, 'CLI', '\\x01', 'laptop', 0)", key, asker)
	exec(t, st, `INSERT INTO pending_decisions (kind, machine_id, user_id, body, expires_at)
		VALUES ('access_request', $1, $2, jsonb_build_object('deviceKeyId', $3::uuid, 'permissions', '["VIEW"]'::jsonb, 'reason', 'please'),
		        now() + interval '1 hour')`, m, asker, key)
	if got := pending(t, st)[m]; !slices.Contains(got.UserIDs, asker) || !slices.Equal(got.Kinds, []string{"requests"}) {
		t.Fatalf("request names the requester: %+v", got)
	}

	clearChanges(t, st)
	// An owner reduction is an access change of the machine (the trigger that replaced machine_reductions').
	if _, err := accesschange.Record(context.Background(), st.Queries(), accesschange.Change{
		Kind: accesschange.KindDisableSSH, MachineID: m,
	}); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, st)[m]; !slices.Equal(got.Kinds, []string{"access"}) {
		t.Fatalf("reduction noted as access: %+v", got)
	}

	clearChanges(t, st)
	insertGrant(t, st, m, friend, []string{"VIEW"})
	clearChanges(t, st)
	exec(t, st, "DELETE FROM machines WHERE id = $1", m)
	got = pending(t, st)
	if !slices.Contains(got[m].Kinds, "removed") || !slices.Contains(got[m].UserIDs, owner) || !slices.Contains(got[m].UserIDs, friend) {
		t.Fatalf("removal names the owner and active grantees: %+v", got[m])
	}
}

// TestBuildAudience: the machine's change goes to the owner and VIEW grantees; people noted besides them get only
// the related kinds; a removed machine's change still goes out (Portal adds administrators).
func TestBuildAudience(t *testing.T) {
	m, removed := uuid.New(), uuid.New()
	owner, viewer, former, role := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	rows := []notifybridge.PendingChange{
		{MachineID: m, Kinds: []string{"state", "access", "state"}, UserIDs: []uuid.UUID{former, viewer}},
		{MachineID: removed, Kinds: []string{"removed", "access"}, UserIDs: []uuid.UUID{owner}},
	}
	audiences := []db.ListMachineAudiencesRow{{MachineID: m, OwnerUserID: owner, UserIds: []uuid.UUID{viewer}, RoleIds: []uuid.UUID{role}}}
	got := notifybridge.BuildMachineChanges(rows, audiences, quiet)
	want := []notifybridge.Change{
		{MachineID: m.String(), Kinds: []string{"access", "state"}, UserIDs: []string{owner.String(), viewer.String()}, RoleIDs: []string{role.String()}},
		{MachineID: m.String(), Kinds: []string{"access"}, UserIDs: []string{former.String()}, RoleIDs: []string{}},
		{MachineID: removed.String(), Kinds: []string{"access", "removed"}, UserIDs: []string{}, RoleIDs: []string{}},
		{MachineID: removed.String(), Kinds: []string{"access", "removed"}, UserIDs: []string{owner.String()}, RoleIDs: []string{}},
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if string(a) != string(b) {
		t.Fatalf("got  %s\nwant %s", a, b)
	}
}

// TestFlushDelivery: one request carries every pending machine; 200 deletes them, a change merged during the send
// stays; the pace holds the next request back; 429 waits Retry-After; 401 keeps the rows.
func TestFlushDelivery(t *testing.T) {
	st := storetest.Open(t)
	owner := uuid.New()
	a := insertMachine(t, st, "a", owner)
	b := insertMachine(t, st, "b", owner)
	exec(t, st, "UPDATE machines SET online = true WHERE id = ANY($1)", []uuid.UUID{a, b})

	var mu sync.Mutex
	var bodies []map[string][]notifybridge.Change
	status, retryAfter := http.StatusOK, ""
	var during func()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != notifybridge.MachineChangePath || r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("request %s", r.URL.Path)
		}
		var body map[string][]notifybridge.Change
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		if during != nil {
			during()
		}
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := notifybridge.NewMachineChangeSender(st, notifybridge.NewBridge(srv.URL, "t"), quiet, func() time.Time { return clock })

	due(t, st)
	// A change to b lands while the request is in flight: it is not lost.
	during = func() { exec(t, st, "UPDATE machines SET transport = 'tcp' WHERE id = $1", b); during = nil }
	next, err := s.Flush(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 || len(bodies[0]["changes"]) != 2 {
		t.Fatalf("one request for both machines: %+v", bodies)
	}
	if left := pending(t, st); len(left) != 1 || left[b].MachineID != b {
		t.Fatalf("only the merged change stays: %+v", left)
	}
	if next != notifybridge.Pace {
		t.Fatalf("more is pending, next try after the pace: %v", next)
	}
	if wait, _ := s.Flush(context.Background()); wait != notifybridge.Pace || len(bodies) != 1 {
		t.Fatalf("the pace holds the next request: %v, %d", wait, len(bodies))
	}

	clock = clock.Add(notifybridge.Pace)
	status, retryAfter = http.StatusTooManyRequests, "7"
	if wait, _ := s.Flush(context.Background()); wait != 7*time.Second {
		t.Fatalf("429 waits Retry-After: %v", wait)
	}
	if len(pending(t, st)) != 1 {
		t.Fatal("429 keeps the change")
	}

	clock = clock.Add(7 * time.Second)
	status, retryAfter = http.StatusUnauthorized, ""
	if wait, _ := s.Flush(context.Background()); wait != 10*time.Minute {
		t.Fatalf("401 pauses: %v", wait)
	}
	if len(pending(t, st)) != 1 {
		t.Fatal("401 keeps the change")
	}

	clock = clock.Add(10 * time.Minute)
	status = http.StatusOK
	if wait, _ := s.Flush(context.Background()); wait != 0 || len(pending(t, st)) != 0 {
		t.Fatalf("delivered: %v %v", wait, pending(t, st))
	}
	clock = clock.Add(notifybridge.Pace)
	if wait, _ := s.Flush(context.Background()); wait != 0 || len(bodies) != 4 {
		t.Fatalf("nothing pending sends nothing: %d", len(bodies))
	}
}
