package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext/golden"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMetricsHandlerMatchesGolden scrapes the connect-api listener and compares its families with
// deploy/metrics/connect-api.txt, the list the Grafana dashboards and alert rules are checked against. The state gauges
// read the database: an empty queue and no open decision read 0 per channel and kind.
func TestMetricsHandlerMatchesGolden(t *testing.T) {
	st := storetest.Open(t)
	if _, err := st.Pool().Exec(t.Context(), `INSERT INTO bridge_outbox (id, channel, payload, created_at)
		VALUES ('metrics-test', 'notify', '{}', now() - interval '90 seconds')`); err != nil {
		t.Fatal(err)
	}
	h := MetricsHandler(st, nil)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("scrape: %d", resp.Code)
	}
	body := resp.Body.String()
	names := promtext.FamilyNames(body)
	golden.Check(t, "../../deploy/metrics/connect-api.txt", names)
	if strings.Join(names, ",") != strings.Join(MetricNames(st), ",") {
		t.Errorf("MetricNames differs from the scrape:\n%v\n%v", MetricNames(st), names)
	}
	for _, want := range []string{
		`hsulab_connect_outbox_pending{channel="notify"} 1` + "\n",
		`hsulab_connect_outbox_pending{channel="machine_change"} 0` + "\n",
		`hsulab_connect_pending_decisions_open{kind="signing_request"} 0` + "\n",
		`hsulab_connect_feed_head_seq `,
		`hsulab_connect_db_pool_connections{state="max"} `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape has no %q", want)
		}
	}
	if !strings.Contains(body, `hsulab_connect_outbox_oldest_age_seconds{channel="notify"} 9`) {
		t.Errorf("oldest age of the notify queue is not about 90 s:\n%s", body)
	}
}
