package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// AccessViews are computed by connect-api on read (PROTOCOL.md 12.17). The relay asks for the view of a machine's owner
// when the machine connects or asks for it, and asks again for the owners of its online machines when an access_view hint
// arrives on the feed. A view whose entries did not change is not pushed again.
const (
	// viewRefreshDelay gathers the hints of a burst into one refresh.
	viewRefreshDelay = 100 * time.Millisecond
	// viewsMaxBytes bounds one GET /internal/access-views answer.
	viewsMaxBytes = 32 << 20
	// viewsBatch is the most owners one request names.
	viewsBatch = 500
)

// accessViewsChanged handles an access_view hint: every held view is stale, and the views of the owners of online
// machines are asked for again.
func (r *Relay) accessViewsChanged() []func() {
	r.dir.markAccessViewsStale()
	r.invalidateMeshViews()
	return []func(){r.scheduleViewRefresh}
}

// scheduleViewRefresh wakes the refresh loop. A wake while one is pending is folded into it.
func (r *Relay) scheduleViewRefresh() {
	select {
	case r.viewRefresh <- struct{}{}:
	default:
	}
}

// runViewRefresh refreshes the views of the online owners after each hint, until ctx ends.
func (r *Relay) runViewRefresh(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.viewRefresh:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(viewRefreshDelay):
		}
		select {
		case <-r.viewRefresh:
		default:
		}
		owners := r.onlineOwners()
		for start := 0; start < len(owners); start += viewsBatch {
			end := min(start+viewsBatch, len(owners))
			if err := r.loadViews(ctx, owners[start:end]); err != nil && ctx.Err() == nil {
				r.log.Warn("access views not refreshed", "code", "access_views_unavailable")
				r.itemError(kindAccessView, "access_views_unavailable")
			}
		}
	}
}

// onlineOwners returns the owners of the online machines, each once.
func (r *Relay) onlineOwners() []string {
	var owners []string
	for _, id := range r.hub.onlineMachines() {
		if owner := r.dir.ownerOf(id); owner != "" && !slices.Contains(owners, owner) {
			owners = append(owners, owner)
		}
	}
	slices.Sort(owners)
	return owners
}

// loadViews asks connect-api for the views of owners, stores them, and pushes each changed view to its owner's online
// machines.
func (r *Relay) loadViews(ctx context.Context, owners []string) error {
	items, err := r.fetchAccessViews(ctx, owners)
	if err != nil {
		return err
	}
	for _, p := range items {
		view, err := accessViewProto(p)
		if err != nil {
			r.log.Warn("access view rejected", "code", "access_view_invalid")
			r.itemError(kindAccessView, "access_view_invalid")
			continue
		}
		if !r.dir.setAccessView(p.OwnerUserID, view) {
			continue
		}
		msg := &controlv1.Envelope{Body: &controlv1.Envelope_AccessView{AccessView: r.dir.accessViewOf(p.OwnerUserID)}}
		for _, id := range r.dir.ownedMachines(p.OwnerUserID, "") {
			_ = r.hub.sendToMachine(id, msg)
		}
	}
	return nil
}

// sendAccessView sends the view of c's owner: the one held when it is current, or one asked for now.
func (r *Relay) sendAccessView(c *carrier) {
	if view := r.dir.accessViewOf(c.userID); view != nil && !r.dir.accessViewStale(c.userID) {
		_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_AccessView{AccessView: view}})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), r.cfg.ProofTimeout)
		defer cancel()
		if err := r.loadViews(ctx, []string{c.userID}); err != nil {
			r.log.Warn("access view not served", "code", "access_views_unavailable", "machine", c.machineID)
			return
		}
		// A changed view was pushed by loadViews; an unchanged one goes to this machine only.
		if view := r.dir.accessViewOf(c.userID); view != nil {
			_ = c.send(&controlv1.Envelope{Body: &controlv1.Envelope_AccessView{AccessView: view}})
		}
	}()
}

// fetchAccessViews reads GET /internal/access-views. Errors carry no body.
func (r *Relay) fetchAccessViews(ctx context.Context, owners []string) ([]accessViewItem, error) {
	q := url.Values{}
	for _, o := range owners {
		q.Add("owner", o)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.FeedURL+"/internal/access-views?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.feedHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("access views status")
	}
	var doc struct {
		Views []accessViewItem `json:"views"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, viewsMaxBytes)).Decode(&doc); err != nil {
		return nil, errors.New("access views body")
	}
	return doc.Views, nil
}
