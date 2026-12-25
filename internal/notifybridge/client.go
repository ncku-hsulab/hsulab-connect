package notifybridge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
)

// Bridge calls Portal's connect-bridge endpoints with the bridge credential. The token is read
// from HSULAB_PORTAL_BRIDGE_TOKEN and is never logged.
type Bridge struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// NewBridge returns a bridge client with a request timeout.
func NewBridge(baseURL, token string) *Bridge {
	return &Bridge{BaseURL: baseURL, Token: token, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

// Response is the part of a Portal reply the senders act on.
type Response struct {
	Status     int
	RetryAfter time.Duration
	Body       []byte
}

// Post sends a JSON body to a connect-bridge path.
func (b *Bridge) Post(ctx context.Context, path string, body []byte) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+b.Token)
	started := time.Now()
	resp, err := b.HTTP.Do(req)
	if err != nil {
		apimetrics.BridgeCall(path, 0, time.Since(started))
		return Response{}, fmt.Errorf("portal bridge %s: %w", path, err)
	}
	apimetrics.BridgeCall(path, resp.StatusCode, time.Since(started))
	defer func() { _ = resp.Body.Close() }()
	// The longest answer names every refused entry of a batch, about 200 bytes each.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := Response{Status: resp.StatusCode, Body: data}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			out.RetryAfter = time.Duration(secs) * time.Second
		}
	}
	return out, nil
}
