package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/retention"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

const infoMetricsTTL = 30 * time.Second

// InfoMetricsHandler serves machine, user and route info on the private scrape listener.
func InfoMetricsHandler(q *db.Queries, relay *RelayMetrics) http.Handler {
	info := infoSnapshot(q, relay)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		body, err := info(r.Context())
		if err != nil {
			http.Error(w, "metrics_unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprint(w, body)
	})
	return mux
}

// infoSnapshot returns the info metrics text, cached for infoMetricsTTL.
func infoSnapshot(q *db.Queries, relay *RelayMetrics) func(context.Context) (string, error) {
	var mu sync.Mutex
	var cached string
	var expires time.Time
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(expires) {
			return cached, nil
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var active []uuid.UUID
		if relay != nil {
			// Machine owners and recent users are still available if the relay lookup fails.
			if users, err := relay.activeUsers(ctx); err == nil {
				active = users
			}
		}
		machines, err := q.ListMachineInfoMetrics(ctx)
		if err != nil {
			return "", err
		}
		users, err := q.ListUserInfoMetrics(ctx, db.ListUserInfoMetricsParams{
			Cutoff:        pgtype.Timestamptz{Time: time.Now().Add(-retention.Retention), Valid: true},
			ActiveUserIds: active,
		})
		if err != nil {
			return "", err
		}
		routes, err := q.ListRouteInfoMetrics(ctx)
		if err != nil {
			return "", err
		}
		cached = formatInfoMetrics(machines, users, routes)
		expires = time.Now().Add(infoMetricsTTL)
		return cached, nil
	}
}

func formatInfoMetrics(machines []db.ListMachineInfoMetricsRow, users []db.ListUserInfoMetricsRow, routes []db.ListRouteInfoMetricsRow) string {
	var b strings.Builder
	b.WriteString("# HELP hsulab_connect_machine_info Connect machine inventory.\n# TYPE hsulab_connect_machine_info gauge\n")
	for _, m := range machines {
		fmt.Fprintf(&b, "hsulab_connect_machine_info{machine_id=%s,name=%s,kind=%s,owner_user_id=%s} 1\n",
			promtext.QuoteLabel(m.ID.String()), promtext.QuoteLabel(m.Name), promtext.QuoteLabel(m.Kind),
			promtext.QuoteLabel(m.OwnerUserID.String()))
	}
	b.WriteString("# HELP hsulab_connect_user_info Connect machine owners and users with an open pipe or recent session.\n# TYPE hsulab_connect_user_info gauge\n")
	for _, u := range users {
		fmt.Fprintf(&b, "hsulab_connect_user_info{user_id=%s,username=%s} 1\n",
			promtext.QuoteLabel(u.ID.String()), promtext.QuoteLabel(u.Username))
	}
	b.WriteString("# HELP hsulab_connect_route_info Connect directory machine routes.\n# TYPE hsulab_connect_route_info gauge\n")
	for _, route := range routes {
		fmt.Fprintf(&b, "hsulab_connect_route_info{route_id=%s,machine_id=%s,host=%s} 1\n",
			promtext.QuoteLabel(route.RouteID.String()), promtext.QuoteLabel(route.MachineID.String()), promtext.QuoteLabel(route.Host))
	}
	return b.String()
}
