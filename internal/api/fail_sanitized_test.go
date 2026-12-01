package api

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestServerErrorsAreSanitized: a 5xx response and its log line carry neither the raw error text (a database message
// here) nor a detail, only the stable code, a correlationId that appears in both places, and the Go type of the cause.
func TestServerErrorsAreSanitized(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{log: slog.New(slog.NewTextHandler(&logs, nil))}
	w := httptest.NewRecorder()
	s.fail(w, internalErr(errors.New(`pq: relation "secret_table" does not exist`)))

	body := w.Body.String()
	if w.Code != 500 {
		t.Fatalf("status %d, want 500", w.Code)
	}
	if strings.Contains(body, "secret_table") || strings.Contains(body, "pq:") || strings.Contains(body, "detail") {
		t.Fatalf("5xx body leaks the cause: %s", body)
	}
	if strings.Contains(logs.String(), "secret_table") {
		t.Fatalf("5xx log leaks the cause: %s", logs.String())
	}
	const key = `"correlationId":"`
	i := strings.Index(body, key)
	if i < 0 {
		t.Fatalf("no correlationId in %s", body)
	}
	rest := body[i+len(key):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatalf("unterminated correlationId in %s", body)
	}
	id := rest[:end]
	if len(id) != 16 || !strings.Contains(logs.String(), "correlationId="+id) {
		t.Fatalf("correlationId %q not in the log: %s", id, logs.String())
	}
}
