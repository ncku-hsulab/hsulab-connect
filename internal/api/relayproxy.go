package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RelayMetrics reads a machine's usage samples from the relay's internal API (PROTOCOL.md 7). The
// relay keeps samples in memory only, so a relay restart empties them.
type RelayMetrics struct {
	network networkFanout
	base    string
	client  *http.Client
}

// NewRelayMetrics returns a client for the relay's internal origin. client should carry the mTLS
// configuration when the relay requires client certificates.
func NewRelayMetrics(base string, client *http.Client) *RelayMetrics {
	return &RelayMetrics{base: base, client: client}
}

// Samples implements MetricsSource. Requests within the last hour use the 1 h range.
func (m *RelayMetrics) Samples(ctx context.Context, machineID uuid.UUID, since time.Time) ([]map[string]any, error) {
	rng := "24h"
	if time.Since(since) <= time.Hour+time.Minute {
		rng = "1h"
	}
	u := fmt.Sprintf("%s/internal/machines/%s/metrics?range=%s", m.base, machineID, rng)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil) //nolint:gosec // base is operator configuration; the ID is a UUID
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req) //nolint:gosec // see request construction above
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay metrics status %d", resp.StatusCode)
	}
	var out struct {
		Samples []map[string]any `json:"samples"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Samples, nil
}

// Live implements LiveSource: the relay's live stream for one machine. Opening it registers a
// watcher, which switches the daemon to 2 s sampling while anyone watches (PROTOCOL.md 7). The
// channel closes when the stream ends or ctx is canceled.
func (m *RelayMetrics) Live(ctx context.Context, machineID uuid.UUID) (<-chan map[string]any, error) {
	u := fmt.Sprintf("%s/internal/machines/%s/metrics/live", m.base, machineID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil) //nolint:gosec // base is operator configuration; the ID is a UUID
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	// The configured client has a whole-request timeout; a stream must not have one.
	stream := *m.client
	stream.Timeout = 0
	resp, err := stream.Do(req) //nolint:gosec,bodyclose // see request construction; the reader goroutine closes the body
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("relay live status %d", resp.StatusCode)
	}
	out := make(chan map[string]any, 4)
	go func() {
		defer close(out)
		defer func() { _ = resp.Body.Close() }()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for scanner.Scan() {
			data, ok := strings.CutPrefix(scanner.Text(), "data: ")
			if !ok {
				continue
			}
			var s map[string]any
			if json.Unmarshal([]byte(data), &s) != nil {
				continue
			}
			select {
			case out <- s:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// activeUsers returns the users of open relay pipes, including those that have yet to report a session.
func (m *RelayMetrics) activeUsers(ctx context.Context) ([]uuid.UUID, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.base+"/internal/metrics/active-users", nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay active users status %d", resp.StatusCode)
	}
	var users []uuid.UUID
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&users); err != nil {
		return nil, err
	}
	return users, nil
}
