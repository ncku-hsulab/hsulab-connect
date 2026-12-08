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

// InfoMetricsHandler serves inventory and recent or connected users on the private scrape listener.
func InfoMetricsHandler(q *db.Queries, relay *RelayMetrics) http.Handler {
	var mu sync.Mutex
	var cached string
	var expires time.Time
	snapshot := func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(expires) {
			return cached, nil
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var active []uuid.UUID
		if relay != nil {
			// Without the relay, names still come from recent sessions; only users connected
			// for the first time in 30 days lack a name until the next scrape.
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
		cached = formatInfoMetrics(machines, users)
		expires = time.Now().Add(infoMetricsTTL)
		return cached, nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		body, err := snapshot(r.Context())
		if err != nil {
			http.Error(w, "metrics_unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprint(w, body)
	})
	return mux
}

func formatInfoMetrics(machines []db.ListMachineInfoMetricsRow, users []db.ListUserInfoMetricsRow) string {
	var b strings.Builder
	b.WriteString("# HELP hsulab_connect_machine_info Connect machine inventory.\n# TYPE hsulab_connect_machine_info gauge\n")
	for _, m := range machines {
		fmt.Fprintf(&b, "hsulab_connect_machine_info{machine_id=%s,name=%s,kind=%s,owner_user_id=%s} 1\n",
			promtext.QuoteLabel(m.ID.String()), promtext.QuoteLabel(m.Name), promtext.QuoteLabel(m.Kind),
			promtext.QuoteLabel(m.OwnerUserID.String()))
	}
	b.WriteString("# HELP hsulab_connect_user_info Connect users with an open pipe or recent session.\n# TYPE hsulab_connect_user_info gauge\n")
	for _, u := range users {
		fmt.Fprintf(&b, "hsulab_connect_user_info{user_id=%s,username=%s} 1\n",
			promtext.QuoteLabel(u.ID.String()), promtext.QuoteLabel(u.Username))
	}
	return b.String()
}
