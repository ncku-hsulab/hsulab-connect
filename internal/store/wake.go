package store

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"
)

// WakeChannel is the NOTIFY channel the wake triggers of db/migrations use. The payload is a topic: TopicFeed,
// TopicMachineChange, TopicPortalSync, or TopicOutbox followed by the outbox channel. It carries no data; readers query as before.
const WakeChannel = "connect_wake"

// Wake topics.
const (
	// TopicFeed is notified when feed_items gets rows (the relay feed, PROTOCOL.md section 7).
	TopicFeed = "feed"
	// TopicOutbox prefixes the bridge_outbox channel that got rows: "outbox:notify", "outbox:machine_event".
	TopicOutbox = "outbox:"
	// TopicMachineChange is notified when machine_changes gets a change (P8, internal/machinechanges).
	TopicMachineChange = "machine_change"
	// TopicPortalSync is notified when a device-key revocation or a chain root changes (internal/portalsync sends them to Portal).
	TopicPortalSync = "portal_sync"
)

// Listener reconnect timing.
const (
	listenMinBackoff = 500 * time.Millisecond
	listenMaxBackoff = 30 * time.Second
	listenPing       = time.Minute
)

// Wake returns a channel that is closed when topic is next notified, or when the listener connects or reconnects
// (a notification may have been missed in between). A reader takes the channel before it reads, then waits on it.
func (s *Store) Wake(topic string) <-chan struct{} {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.topics == nil {
		s.topics = map[string]chan struct{}{}
	}
	ch, ok := s.topics[topic]
	if !ok {
		ch = make(chan struct{})
		s.topics[topic] = ch
	}
	return ch
}

// Listening reports whether notifications can be trusted to arrive now. While it is false, readers poll at their
// short interval.
func (s *Store) Listening() bool { return s.listening.Load() }

// notifyTopic wakes the readers of one topic.
func (s *Store) notifyTopic(topic string) {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if ch, ok := s.topics[topic]; ok {
		close(ch)
		delete(s.topics, topic)
	}
}

// notifyAll wakes every reader: the connection came or went.
func (s *Store) notifyAll() {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	for topic, ch := range s.topics {
		close(ch)
		delete(s.topics, topic)
	}
}

// Listen keeps one pooled connection on LISTEN WakeChannel until ctx ends, reconnecting with backoff. Only the
// connect-api process runs it; without it, Listening stays false and readers poll as before.
func (s *Store) Listen(ctx context.Context, log *slog.Logger) {
	backoff := listenMinBackoff
	warned := false
	for ctx.Err() == nil {
		err := s.listenOnce(ctx, func() {
			backoff = listenMinBackoff
			if warned {
				log.Info("wake listener is back")
			}
			warned = false
		})
		if ctx.Err() != nil {
			return
		}
		if !warned {
			log.Warn("wake listener lost its connection; polling until it is back", "error", err.Error())
			warned = true
		}
		wait := backoff + rand.N(backoff/2+1) //nolint:gosec // retry jitter only
		backoff = min(backoff*2, listenMaxBackoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// listenOnce runs one LISTEN session; up is called once it listens. It returns the error that ended it.
func (s *Store) listenOnce(ctx context.Context, up func()) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() {
		s.listening.Store(false)
		s.notifyAll()
		// The session holds a LISTEN: it must not go back to the pool.
		_ = conn.Conn().Close(context.WithoutCancel(ctx))
		conn.Release()
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+WakeChannel); err != nil {
		return err
	}
	s.listening.Store(true)
	up()
	s.notifyAll()
	for {
		// A dead peer can look connected for minutes: a quiet minute ends in a round trip.
		waitCtx, cancel := context.WithTimeout(ctx, listenPing)
		n, err := conn.Conn().WaitForNotification(waitCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			if _, err := conn.Exec(ctx, "SELECT 1"); err != nil {
				return err
			}
			continue
		}
		if n.Channel == WakeChannel {
			s.notifyTopic(n.Payload)
		}
	}
}
