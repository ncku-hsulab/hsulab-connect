package api

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// stateMetricsTTL caches the gauges read from the database. Every replica reads the same rows, so dashboards take max().
const stateMetricsTTL = 15 * time.Second

// outboxChannels are the bridge_outbox channels; each is written even when empty, so a drained queue reads 0.
var outboxChannels = []string{"notify", "machine_event", notifybridge.ChannelMachineChange}

// pendingKinds are the pending-decision kinds; each is written even when none is open.
var pendingKinds = []string{pending.KindAccessRequest, pending.KindSigningRequest, pending.KindDeviceLink, pending.KindAccountConfirmation}

// MetricsHandler serves everything connect-api exposes on the private scrape listener: the info metrics (cached 30 s), the
// live families of apimetrics, the database state gauges (cached 15 s), the pool and the wake listener.
func MetricsHandler(st *store.Store, relay *RelayMetrics) http.Handler {
	info := infoSnapshot(st.Queries(), relay)
	state := &stateGauges{q: st.Queries()}
	var reg promtext.Registry
	reg.Register(state.families()...)
	reg.Register(poolFamilies(st.Pool())...)
	reg.Register(promtext.NewGauge("hsulab_connect_wake_listening",
		"1 while this replica's LISTEN connection is up (0: the feed and outbox senders fall back to polling).",
		func() float64 {
			if st.Listening() {
				return 1
			}
			return 0
		}))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		body, err := info(r.Context())
		if err != nil {
			http.Error(w, "metrics_unavailable", http.StatusServiceUnavailable)
			return
		}
		state.refresh(r.Context())
		var b bytes.Buffer
		b.WriteString(body)
		apimetrics.Registry.Write(&b)
		reg.Write(&b)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write(b.Bytes())
	})
	return mux
}

// MetricNames lists every family MetricsHandler writes, for the golden list test.
func MetricNames(st *store.Store) []string {
	var reg promtext.Registry
	reg.Register((&stateGauges{}).families()...)
	reg.Register(poolFamilies(st.Pool())...)
	names := []string{"hsulab_connect_machine_info", "hsulab_connect_user_info", "hsulab_connect_route_info"}
	names = append(names, apimetrics.Registry.Names()...)
	names = append(names, reg.Names()...)
	return append(names, "hsulab_connect_wake_listening")
}

// stateGauges reads the feed head, open pending decisions and the bridge outbox backlog, at most every stateMetricsTTL.
type stateGauges struct {
	q *db.Queries

	mu      sync.Mutex
	expires time.Time
	ok      bool
	head    int64
	open    map[string]int64
	backlog map[string]db.BridgeOutboxBacklogRow
}

// refresh re-reads the state when the cache expired. A failed read leaves the families empty for this scrape, so a
// dashboard shows a gap instead of a stale value.
func (g *stateGauges) refresh(ctx context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Now().Before(g.expires) {
		return
	}
	g.expires = time.Now().Add(stateMetricsTTL)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	head, err := g.q.FeedHeadSeq(ctx)
	if err != nil {
		g.ok = false
		return
	}
	open, err := g.q.CountOpenPendingDecisionsByKind(ctx)
	if err != nil {
		g.ok = false
		return
	}
	backlog, err := g.q.BridgeOutboxBacklog(ctx)
	if err != nil {
		g.ok = false
		return
	}
	g.ok, g.head = true, head
	g.open = map[string]int64{}
	for _, row := range open {
		g.open[row.Kind] = row.Open
	}
	g.backlog = map[string]db.BridgeOutboxBacklogRow{}
	for _, row := range backlog {
		g.backlog[row.Channel] = row
	}
}

func (g *stateGauges) families() []promtext.Family {
	read := func(fn func() []promtext.Sample) func() []promtext.Sample {
		return func() []promtext.Sample {
			g.mu.Lock()
			defer g.mu.Unlock()
			if !g.ok {
				return nil
			}
			return fn()
		}
	}
	return []promtext.Family{
		promtext.NewGaugeVec("hsulab_connect_feed_head_seq",
			"Newest feed sequence number; the relay's lag is this minus relay_feed_seq.",
			read(func() []promtext.Sample { return []promtext.Sample{{V: float64(g.head)}} })),
		promtext.NewGaugeVec("hsulab_connect_pending_decisions_open",
			"Pending decisions waiting for an answer, by kind.",
			read(func() []promtext.Sample {
				out := make([]promtext.Sample, 0, len(pendingKinds))
				for _, kind := range pendingKinds {
					out = append(out, promtext.Sample{Values: []string{kind}, V: float64(g.open[kind])})
				}
				return out
			}), "kind"),
		promtext.NewGaugeVec("hsulab_connect_outbox_pending",
			"Portal bridge outbox rows not yet delivered, by channel.",
			read(func() []promtext.Sample {
				out := make([]promtext.Sample, 0, len(outboxChannels))
				for _, ch := range outboxChannels {
					out = append(out, promtext.Sample{Values: []string{ch}, V: float64(g.backlog[ch].Pending)})
				}
				return out
			}), "channel"),
		promtext.NewGaugeVec("hsulab_connect_outbox_oldest_age_seconds",
			"Age of the oldest undelivered Portal bridge outbox row, by channel (0 when none waits).",
			read(func() []promtext.Sample {
				out := make([]promtext.Sample, 0, len(outboxChannels))
				for _, ch := range outboxChannels {
					out = append(out, promtext.Sample{Values: []string{ch}, V: g.backlog[ch].OldestAgeSeconds})
				}
				return out
			}), "channel"),
	}
}

// poolFamilies reads the connection pool at scrape time.
func poolFamilies(pool *pgxpool.Pool) []promtext.Family {
	return []promtext.Family{
		promtext.NewGaugeVec("hsulab_connect_db_pool_connections",
			"Database pool connections of this replica, by state (acquired, idle, total, max).",
			func() []promtext.Sample {
				s := pool.Stat()
				return []promtext.Sample{
					{Values: []string{"acquired"}, V: float64(s.AcquiredConns())},
					{Values: []string{"idle"}, V: float64(s.IdleConns())},
					{Values: []string{"total"}, V: float64(s.TotalConns())},
					{Values: []string{"max"}, V: float64(s.MaxConns())},
				}
			}, "state"),
		promtext.NewCounterFunc("hsulab_connect_db_pool_acquires_empty_total",
			"Pool acquires that had to wait because no connection was idle.",
			func() []promtext.Sample { return []promtext.Sample{{V: float64(pool.Stat().EmptyAcquireCount())}} }),
		promtext.NewCounterFunc("hsulab_connect_db_pool_acquire_wait_seconds_total",
			"Total time pool acquires waited for a connection.",
			func() []promtext.Sample { return []promtext.Sample{{V: pool.Stat().AcquireDuration().Seconds()}} }),
	}
}
