//go:build connect2

package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

// One reader per carrier. A fresh snapshot must arrive before listening.
// A stream outage tears down the carrier and withdraws all old state.
func (s *edgeService) syncEdge(ctx context.Context, ready chan struct{}) error {
	for {
		err := s.receiveEdge(ctx, func() {
			if ready != nil {
				close(ready)
				ready = nil
			}
		})
		if err != nil {
			return err
		}
		// Only gateway and older APIs return a single JSON snapshot.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(internalfeed.EdgeHeartbeat):
		}
	}
}

func (s *edgeService) receiveEdge(parent context.Context, ready func()) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	timeout := time.AfterFunc(s.cfg.ProofTimeout, cancel)
	defer timeout.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.FeedURL+"/internal/edge-state?kind="+url.QueryEscape(s.kind), nil)
	if err != nil {
		return err
	}
	if s.kind == "web-terminal" {
		req.Header.Set("Accept", internalfeed.EdgeStreamType)
	}
	resp, err := s.feedHTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errEdgeState
	}
	if resp.Header.Get("Content-Type") != internalfeed.EdgeStreamType {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFrameBytes+1))
		if err != nil || !timeout.Stop() || ctx.Err() != nil {
			return errEdgeState
		}
		if err := s.applyEdge(raw); err != nil {
			return err
		}
		ready()
		return nil
	}
	if s.kind != "web-terminal" {
		return errEdgeState
	}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(nil, maxFrameBytes+1)
	lines.Split(edgeLine)
	first := true
	for lines.Scan() {
		if !timeout.Stop() || ctx.Err() != nil {
			return errEdgeState
		}
		timeout.Reset(internalfeed.EdgeHeartbeat + s.cfg.ProofTimeout)
		if first || len(lines.Bytes()) != 0 {
			if err := s.applyEdge(lines.Bytes()); err != nil {
				return err
			}
			if first {
				first = false
				ready()
			}
		}
	}
	return errEdgeState
}

// An EOF fragment must never become an authoritative snapshot.
func edgeLine(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return 0, nil, nil
}

func (s *edgeService) applyEdge(raw []byte) error {
	var state internalfeed.EdgeState
	if len(raw) > maxFrameBytes || json.Unmarshal(raw, &state) != nil || state.Routes == nil || state.Machines == nil || state.TerminalKeys == nil || state.Changes == nil {
		return errEdgeState
	}
	if s.kind == "gateway" {
		if len(state.Machines)+len(state.TerminalKeys)+len(state.Changes) != 0 {
			return errEdgeState
		}
		return s.routes.replace(state.Routes)
	}
	return s.replaceTerminal(state)
}
