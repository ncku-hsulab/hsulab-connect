package notifybridge_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestChainEventsStayOrderedPerUser: a chain_created in backoff holds back a later chain_reset of the same user, so
// Portal never sees the reset before the created it follows. Other users and other topics are not held back.
func TestChainEventsStayOrderedPerUser(t *testing.T) {
	st := storetest.Open(t)
	q := st.Queries()
	ctx := t.Context()
	alice, bob := uuid.New(), uuid.New()
	enqueue := func(id, topic string, recipient uuid.UUID) {
		t.Helper()
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{ID: id, Topic: topic, Recipient: recipient.String(), Data: map[string]any{}}); err != nil {
			t.Fatal(err)
		}
	}
	enqueue("connect.chain_created:a1", notifybridge.TopicChainCreated, alice)
	enqueue("connect.chain_reset:a2", notifybridge.TopicChainReset, alice)
	enqueue("connect.access_decided:x", notifybridge.TopicAccessDecided, alice)
	enqueue("connect.chain_reset:b1", notifybridge.TopicChainReset, bob)

	// The chain_created fails transiently: it is in backoff.
	if _, err := st.Pool().Exec(ctx, "UPDATE bridge_outbox SET next_attempt_at = now() + interval '1 hour' WHERE id = $1", "connect.chain_created:a1"); err != nil {
		t.Fatal(err)
	}
	due := func() map[string]bool {
		t.Helper()
		rows, err := q.ListDueNotifyOutbox(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, r := range rows {
			out[r.ID] = true
		}
		return out
	}
	got := due()
	if got["connect.chain_reset:a2"] {
		t.Fatal("chain_reset sent before the chain_created it follows (backoff)")
	}
	if !got["connect.access_decided:x"] || !got["connect.chain_reset:b1"] {
		t.Fatalf("other events held back: %v", got)
	}

	// Once the chain_created is delivered, the reset goes out, in order.
	if _, err := q.MarkBridgeOutboxDone(ctx, "connect.chain_created:a1"); err != nil {
		t.Fatal(err)
	}
	if !due()["connect.chain_reset:a2"] {
		t.Fatal("chain_reset not sent after the earlier chain event is done")
	}
}
