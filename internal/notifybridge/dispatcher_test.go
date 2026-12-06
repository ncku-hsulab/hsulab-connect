package notifybridge_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// fakePortal records notify calls and answers with the configured status.
type fakePortal struct {
	mu     sync.Mutex
	status int
	calls  [][]json.RawMessage
	srv    *httptest.Server
}

func newFakePortal(t *testing.T, status int) *fakePortal {
	fp := &fakePortal{status: status}
	fp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Events []json.RawMessage `json:"events"`
		}
		_ = json.Unmarshal(body, &req)
		fp.mu.Lock()
		fp.calls = append(fp.calls, req.Events)
		code := fp.status
		fp.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer bridge-test-token" {
			code = http.StatusUnauthorized
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakePortal) batches() [][]json.RawMessage {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([][]json.RawMessage(nil), fp.calls...)
}

func event(id string, recipient uuid.UUID) notifybridge.Event {
	return notifybridge.Event{ID: id, Topic: notifybridge.TopicAccessRequest, Recipient: recipient.String(), Data: map[string]any{"n": id}}
}

func countOutbox(t *testing.T, st *store.Store, where string) int {
	t.Helper()
	var n int
	if err := st.Pool().QueryRow(context.Background(), "SELECT count(*) FROM bridge_outbox WHERE "+where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestEnqueueIsIdempotent: the same event ID is stored once, so a retried producer never duplicates.
func TestEnqueueIsIdempotent(t *testing.T) {
	st := storetest.Open(t)
	q := st.Queries()
	recipient := uuid.New()
	for i := 0; i < 3; i++ {
		if err := notifybridge.Enqueue(t.Context(), q, event("connect.access_request:r1:"+recipient.String(), recipient)); err != nil {
			t.Fatal(err)
		}
	}
	if n := countOutbox(t, st, "channel = 'notify'"); n != 1 {
		t.Fatalf("rows %d, want 1", n)
	}
}

// TestDispatcherBatchesAndRetries covers the batch size, the 10 s spacing, and retry after failure.
func TestDispatcherBatchesAndRetries(t *testing.T) {
	st := storetest.Open(t)
	q := st.Queries()
	recipient := uuid.New()
	for i := 0; i < 250; i++ {
		if err := notifybridge.Enqueue(t.Context(), q, event("ev-"+uuid.NewString(), recipient)); err != nil {
			t.Fatal(err)
		}
	}
	fp := newFakePortal(t, http.StatusOK)
	clock := time.Now()
	now := func() time.Time { return clock }
	d := notifybridge.NewDispatcher(st, notifybridge.NewBridge(fp.srv.URL, "bridge-test-token"), slog.Default(), now)

	if err := d.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := fp.batches(); len(got) != 1 || len(got[0]) != notifybridge.MaxBatch {
		t.Fatalf("first batch %d calls, sizes %v", len(got), len(got))
	}
	// A full batch: the sender comes back when the interval allows, without a poll.
	sentAt := clock
	if want := sentAt.Add(notifybridge.MinInterval); !d.Gate().Equal(want) {
		t.Fatalf("gate after a full batch %v, want %v", d.Gate(), want)
	}
	// Within 10 s nothing is sent.
	clock = clock.Add(5 * time.Second)
	_ = d.Flush(context.Background())
	if len(fp.batches()) != 1 {
		t.Fatalf("sent within 10 s")
	}
	if want := sentAt.Add(notifybridge.MinInterval); !d.Gate().Equal(want) {
		t.Fatalf("gate while held back %v, want %v", d.Gate(), want)
	}
	clock = clock.Add(6 * time.Second)
	_ = d.Flush(context.Background())
	if b := fp.batches(); len(b) != 2 || len(b[1]) != 50 {
		t.Fatalf("second batch: %v", len(b))
	}
	if n := countOutbox(t, st, "channel = 'notify' AND done_at IS NULL"); n != 0 {
		t.Fatalf("%d events still pending", n)
	}

	// A failing Portal keeps the event queued with a later attempt time.
	failing := newFakePortal(t, http.StatusServiceUnavailable)
	if err := notifybridge.Enqueue(t.Context(), q, event("retry-me", recipient)); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	d2 := notifybridge.NewDispatcher(st, notifybridge.NewBridge(failing.srv.URL, "bridge-test-token"), slog.Default(), now)
	_ = d2.Flush(context.Background())
	if n := countOutbox(t, st, "id = 'retry-me' AND done_at IS NULL AND attempts = 1 AND next_attempt_at > now()"); n != 1 {
		t.Fatalf("event not scheduled for retry")
	}
}

// TestBackoff doubles from 5 s and caps at one hour.
func TestBackoff(t *testing.T) {
	if notifybridge.Backoff(1) != 5*time.Second || notifybridge.Backoff(2) != 10*time.Second {
		t.Fatalf("unexpected backoff")
	}
	if notifybridge.Backoff(100) != time.Hour {
		t.Fatalf("backoff not capped")
	}
}
