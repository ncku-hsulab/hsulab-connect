package store

import (
	"net/url"
	"testing"
)

// TestWithRuntimeParamsAddsSessionSettings: the migration pool's session settings are in the connection
// string, keep the existing query, and are refused for non-URL connection strings.
func TestWithRuntimeParamsAddsSessionSettings(t *testing.T) {
	got, err := withRuntimeParams("postgres://connect@db/connect?sslmode=require",
		map[string]string{"statement_timeout": "0", "lock_timeout": "30s"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("statement_timeout") != "0" || q.Get("lock_timeout") != "30s" || q.Get("sslmode") != "require" {
		t.Fatalf("query = %v", q)
	}
	if same, _ := withRuntimeParams("postgres://h/d", nil); same != "postgres://h/d" {
		t.Fatalf("empty params changed the string: %s", same)
	}
	if _, err := withRuntimeParams("host=db dbname=connect", map[string]string{"lock_timeout": "30s"}); err == nil {
		t.Fatal("keyword connection strings must be refused")
	}
}
