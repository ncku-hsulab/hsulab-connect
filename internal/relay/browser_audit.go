package relay

import (
	"sync"
	"time"
)

// Audit of the browser endpoint (PROTOCOL.md 12.8). A stream that opens is audited as session.open with its key,
// session and source. A refusal is audited as browser.refused. Refusals come from anyone who reaches the endpoint, so
// they are limited per window: the first browserRefusalsPerWindow are audited one by one, the rest are counted per
// code and written as one aggregated item (Count) at the next uplink flush. Nothing is dropped silently.

const (
	// browserRefusalWindow is the window in which individual refusals are audited.
	browserRefusalWindow = 10 * time.Second
	// browserRefusalsPerWindow is how many refusals are audited one by one in a window.
	browserRefusalsPerWindow = 50
	// refusalAction is the audit action of a refused browser connection.
	refusalAction = "browser.refused"
)

// browserWho names what a refused browser connection was after, once the relay knows it. A connection refused before
// its hello carries nothing but its source.
type browserWho struct {
	userID    string
	keyID     string
	machineID string
}

// refusalAudit rate-limits and aggregates the refusal audit events of the browser endpoint.
type refusalAudit struct {
	mu          sync.Mutex
	windowStart time.Time
	audited     int
	suppressed  map[string]uint64
}

// admit reports whether a refusal with code is audited one by one now. Otherwise it is counted for the aggregate.
func (a *refusalAudit) admit(now time.Time, code string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.windowStart.IsZero() || now.Sub(a.windowStart) >= browserRefusalWindow {
		a.windowStart = now
		a.audited = 0
	}
	if a.audited < browserRefusalsPerWindow {
		a.audited++
		return true
	}
	if a.suppressed == nil {
		a.suppressed = make(map[string]uint64)
	}
	a.suppressed[code]++
	return false
}

// drain returns one aggregated audit item per code that was counted but not audited, and clears the counts.
func (a *refusalAudit) drain(at string) []auditItem {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]auditItem, 0, len(a.suppressed))
	for code, n := range a.suppressed {
		out = append(out, auditItem{At: at, Action: refusalAction, Transport: browserTransport, Reason: code, Count: n})
	}
	a.suppressed = nil
	return out
}

// auditBrowserRefusal counts a refused browser connection and audits it, subject to the refusal limit.
func (r *Relay) auditBrowserRefusal(bs *browserStream, code string, who browserWho) {
	if !r.refusals.admit(time.Now(), code) {
		return
	}
	r.uplink.auditEvent(auditItem{
		At: nowString(), MachineID: who.machineID, Action: refusalAction, Transport: browserTransport,
		UserID: who.userID, KeyID: who.keyID, SourceIP: bs.source, Reason: code,
	})
}
