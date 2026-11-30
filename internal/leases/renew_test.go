package leases_test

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

	"github.com/ncku-hsulab/hsulab-connect/internal/leases"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRenewOnlyTemporaryRoutes: persistent machine routes are never sent, and a second call within
// 60 s is not made.
func TestRenewOnlyTemporaryRoutes(t *testing.T) {
	st := storetest.Open(t)
	machine := storetest.SeedMachine(t, st, "gpu1")
	temp := "TEMPORARY"
	tempRoute := storetest.SeedRoute(t, st, machine, &temp)
	persistent := storetest.SeedRoute(t, st, machine, nil)

	var mu sync.Mutex
	var bodies [][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			RouteIDs []string `json:"routeIds"`
		}
		_ = json.Unmarshal(raw, &req)
		mu.Lock()
		bodies = append(bodies, req.RouteIDs)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	holders := func(context.Context) ([]uuid.UUID, error) { return []uuid.UUID{tempRoute, persistent}, nil }
	clock := time.Now()
	r := leases.NewRenewer(st, notifybridge.NewBridge(srv.URL, "t"), holders, slog.Default(), func() time.Time { return clock })
	if err := r.Renew(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(10 * time.Second)
	if err := r.Renew(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("calls %d, want 1", len(bodies))
	}
	if len(bodies[0]) != 1 || bodies[0][0] != tempRoute.String() {
		t.Fatalf("renewed %v, want only the temporary route", bodies[0])
	}
}
