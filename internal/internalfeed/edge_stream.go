package internalfeed

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

const (
	// EdgeStreamType opts into the terminal-only replacement stream.
	EdgeStreamType = "application/x-ndjson"
	// EdgeHeartbeat bounds silence between updates on a healthy connection.
	EdgeHeartbeat  = 3 * time.Second
	edgeBatchDelay = 100 * time.Millisecond
)

// The dedicated edge CA and the Portal proof have already been checked.
// An open response must not extend trust past certificate expiry or rotation.
func (h *handler) streamTerminal(w http.ResponseWriter, r *http.Request) {
	leaf := r.TLS.PeerCertificates[0]
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		http.Error(w, "edge_denied", http.StatusForbidden)
		return
	}
	id := policy.KeyIDFor(pub)
	authorized := func() bool {
		if !time.Now().Before(leaf.NotAfter) {
			return false
		}
		proof, err := h.signer.Edge(r.Context(), "web-terminal")
		return err == nil && matchesEdgeKey(proof, id)
	}
	w.Header().Set("Content-Type", EdgeStreamType)
	pushTerminal(r.Context(), w, h.st, authorized, func() (EdgeState, error) {
		return h.readEdgeState(r.Context(), "web-terminal")
	})
}

type terminalWake interface {
	Wake(string) <-chan struct{}
	Listening() bool
	Changed() <-chan struct{}
}

// Subscribe before each transaction. A notification arriving during a
// snapshot closes the captured channel and schedules one more transaction.
// Keepalives are independent of unrelated wakeups and carry no feed position.
func pushTerminal(ctx context.Context, w http.ResponseWriter, st terminalWake, authorized func() bool, read func() (EdgeState, error)) {
	rc := http.NewResponseController(w)
	send := func(raw []byte) bool {
		err := rc.SetWriteDeadline(time.Now().Add(EdgeHeartbeat))
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err = w.Write(append(raw, '\n')); err != nil || rc.Flush() != nil {
			return false
		}
		err = rc.SetWriteDeadline(time.Time{})
		return err == nil || errors.Is(err, http.ErrNotSupported)
	}
	heart := time.NewTicker(EdgeHeartbeat)
	defer heart.Stop()
	reconcile := time.NewTimer(feedFallback)
	defer reconcile.Stop()
	var digest [sha256.Size]byte
	first := true
	for ctx.Err() == nil {
		wake := st.Wake(store.TopicFeed)
		var local <-chan struct{}
		if !st.Listening() {
			local = st.Changed()
		}
		state, err := read()
		if err != nil || !authorized() {
			return
		}
		raw, err := json.Marshal(state)
		if err != nil {
			return
		}
		hash := sha256.Sum256(raw)
		if first || hash != digest {
			if !send(raw) {
				return
			}
			first = false
			digest = hash
			heart.Reset(EdgeHeartbeat)
		}
		waitFor := feedFallback
		if !state.nextExpiry.IsZero() {
			waitFor = min(waitFor, time.Until(state.nextExpiry))
		}
		reconcile.Reset(waitFor)
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			case <-local:
			case <-reconcile.C:
				break wait
			case <-heart.C:
				if !authorized() || !send(nil) {
					return
				}
				if !st.Listening() {
					break wait
				}
				continue
			}
			// Bound the batch even under a continuous stream of writes.
			select {
			case <-ctx.Done():
				return
			case <-time.After(edgeBatchDelay):
				break wait
			}
		}
	}
}
