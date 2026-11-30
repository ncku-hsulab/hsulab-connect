package api_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

// requestView is the part of an AccessRequest the undo tests read.
type requestView struct {
	ID          string  `json:"id"`
	Status      string  `json:"status"`
	ExpiresAt   string  `json:"expiresAt"`
	UndoUntil   *string `json:"undoUntil"`
	DecidedAt   *string `json:"decidedAt"`
	DecidedByNm *string `json:"decidedByName"`
}

// newLabRequest creates a request from the grantee for a LAB machine the admin answers.
func newLabRequest(t *testing.T, f *fixture) (string, string) {
	t.Helper()
	gpu := f.enrollMachine("admin", "undo-lab", "LAB")
	grantee := f.users["grantee"]
	r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"FORWARD"}, "reason": "undo test",
		"deviceKeyId": grantee.dkID.String(), "durationSec": 3600,
	})
	f.expect(r, http.StatusCreated, "create request")
	var v requestView
	mustJSON(t, r.body, &v)
	return v.ID, gpu.String()
}

// outboxRows counts delivery rows with the given ID (0 or 1).
func outboxRows(t *testing.T, f *fixture, id string) int {
	t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM bridge_outbox WHERE id = $1", id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestDenyUndoRestoresPending: a deny carries undoUntil about 10 s ahead and queues the requester's notification
// for that time. The decider's undo restores PENDING with the original expiresAt and removes the notification.
// The grantee may not undo (403), and a repeat by the decider returns the same PENDING state.
func TestDenyUndoRestoresPending(t *testing.T) {
	f := newFixture(t)
	id, _ := newLabRequest(t, f)
	var pending requestView
	list := f.call("GET", "/api/v1/requests?role=outgoing", "grantee", nil)
	f.expect(list, http.StatusOK, "outgoing list")
	var items struct {
		Items []requestView `json:"items"`
	}
	mustJSON(t, list.body, &items)
	for _, it := range items.Items {
		if it.ID == id {
			pending = it
		}
	}
	if pending.ExpiresAt == "" || pending.UndoUntil != nil {
		t.Fatalf("pending request %+v", pending)
	}

	denied := f.call("POST", "/api/v1/requests/"+id+"/deny", "admin", nil)
	f.expect(denied, http.StatusOK, "deny")
	var d requestView
	mustJSON(t, denied.body, &d)
	if d.Status != "DENIED" || d.UndoUntil == nil {
		t.Fatalf("deny response %s", denied.body)
	}
	until, err := time.Parse(time.RFC3339Nano, *d.UndoUntil)
	if left := time.Until(until); err != nil || left < 8*time.Second || left > 11*time.Second {
		t.Fatalf("undoUntil %s is not about now + 10 s", *d.UndoUntil)
	}
	if n := outboxRows(t, f, "connect.access_decided:"+id+":DENIED"); n != 1 {
		t.Fatalf("denial notification queued %d times, want 1", n)
	}

	// The requester may not take the denial back.
	expectProblem(t, f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "grantee", nil), http.StatusForbidden, "not_the_decider")

	// The decider does, and gets the state from before the denial, with the same expiresAt.
	undo := f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "admin", nil)
	f.expect(undo, http.StatusOK, "undo")
	var u requestView
	mustJSON(t, undo.body, &u)
	if u.Status != "PENDING" || u.ExpiresAt != pending.ExpiresAt || u.UndoUntil != nil || u.DecidedAt != nil {
		t.Fatalf("restored %s (expiresAt was %s)", undo.body, pending.ExpiresAt)
	}
	if n := outboxRows(t, f, "connect.access_decided:"+id+":DENIED"); n != 0 {
		t.Fatalf("notification still queued after undo")
	}

	// A repeat by the same decider returns the same PENDING state.
	again := f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "admin", nil)
	f.expect(again, http.StatusOK, "second undo")
	var a requestView
	mustJSON(t, again.body, &a)
	if a.Status != "PENDING" || a.ExpiresAt != u.ExpiresAt {
		t.Fatalf("second undo %s", again.body)
	}

	// Not denied any more: 409 request_not_denied, whoever asks (403 is only for a denial by someone else).
	expectProblem(t, f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "grantee", nil), http.StatusConflict, "request_not_denied")
}

// TestDenyUndoRefusedAfterWindow: once the window has ended the undo is refused, and the denial stands. The
// notification then goes out once, and the final decision is recorded once.
func TestDenyUndoRefusedAfterWindow(t *testing.T) {
	f := newFixture(t)
	id, _ := newLabRequest(t, f)
	f.expect(f.call("POST", "/api/v1/requests/"+id+"/deny", "admin", nil), http.StatusOK, "deny")

	// The window ends: move it into the past (the same state the clock would produce).
	if _, err := f.st.Pool().Exec(context.Background(), "UPDATE machine_access_requests SET undo_until = now() - interval '1 second' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Pool().Exec(context.Background(), "UPDATE bridge_outbox SET next_attempt_at = now() - interval '1 second' WHERE id = $1", "connect.access_decided:"+id+":DENIED"); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "admin", nil), http.StatusConflict, "undo_expired")

	// The notification is due now and goes to Portal once.
	var calls int
	var mu sync.Mutex
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "connect.access_decided:"+id+":DENIED") {
			mu.Lock()
			calls++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer portal.Close()
	d := notifybridge.NewDispatcher(f.st, notifybridge.NewBridge(portal.URL, "bridge-test-token"), slog.Default(), nil)
	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	sent := calls
	mu.Unlock()
	if sent != 1 {
		t.Fatalf("denial notification sent %d times after the window, want 1", sent)
	}

	// Final decision: recorded once, then nothing more.
	srv := api.New(api.Config{}, api.Deps{Store: f.st})
	if n, err := srv.FinalizeDenials(context.Background()); err != nil || n != 1 {
		t.Fatalf("finalize: n=%d err=%v", n, err)
	}
	if n, err := srv.FinalizeDenials(context.Background()); err != nil || n != 0 {
		t.Fatalf("second finalize: n=%d err=%v", n, err)
	}
	var audits int
	if err := f.st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action = 'request.decision_final' AND subject = $1", id).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("decision_final audit rows %d err %v", audits, err)
	}
}

// TestUndoOfNotDeniedRequests: a pending request cannot be undone (409); an unknown request is 404.
func TestUndoOfNotDeniedRequests(t *testing.T) {
	f := newFixture(t)
	id, _ := newLabRequest(t, f)
	expectProblem(t, f.call("POST", "/api/v1/requests/"+id+"/undo-deny", "admin", nil), http.StatusConflict, "request_not_denied")
	expectProblem(t, f.call("POST", "/api/v1/requests/"+uuid.NewString()+"/undo-deny", "admin", nil), http.StatusNotFound, "")
}
