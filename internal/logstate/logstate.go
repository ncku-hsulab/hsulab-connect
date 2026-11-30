// Package logstate decides when a repeated failure is worth a log line. A failure is logged once when its run
// starts, its repeats go to debug, and the end of the run is logged once. A dependency that stays down therefore
// does not fill the logs, which keeps the steady-state logs small (data-retention rule).
package logstate

import "sync"

// Tracker remembers the failure code of each key.
type Tracker struct {
	mu   sync.Mutex
	runs map[string]string
}

// Fail records a failure with code under key. It reports whether it starts a new run (log at warn) or repeats the
// current one (log at debug).
func (t *Tracker) Fail(key, code string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.runs == nil {
		t.runs = map[string]string{}
	}
	if cur, ok := t.runs[key]; ok && cur == code {
		return false
	}
	t.runs[key] = code
	return true
}

// Recover records a success under key. It reports whether a failure run ended (log the recovery once).
func (t *Tracker) Recover(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.runs[key]; !ok {
		return false
	}
	delete(t.runs, key)
	return true
}
