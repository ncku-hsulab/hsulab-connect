package relay

import (
	"errors"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestStreamBudgetsAreSeparate: one user, one device and the public routes each have their own budget on a target
// (PROTOCOL.md 8.8, F). Filling one budget does not refuse the others, and a released stream frees its budget.
func TestStreamBudgetsAreSeparate(t *testing.T) {
	r := &Relay{cfg: Config{
		MaxStreamsPerMachine: 100, MaxStreamsPerUserPerMachine: 1, MaxStreamsPerDevicePerMachine: 5,
		MaxPublicStreamsPerMachine: 2,
	}}
	h := newHub(r)
	forward := func(user, key string) *pipe {
		return &pipe{machineID: "m", userID: user, keyID: key, kind: controlv1.StreamHeader_KIND_FORWARD}
	}
	public := func() *pipe {
		return &pipe{machineID: "m", kind: controlv1.StreamHeader_KIND_HTTP_ROUTE}
	}

	first := forward("u1", "k1")
	if err := h.reservePipe(first); err != nil {
		t.Fatalf("first stream: %v", err)
	}
	if err := h.reservePipe(forward("u1", "k2")); !errors.Is(err, errUserStreamLimit) {
		t.Fatalf("second stream of the same user: %v, want the user budget", err)
	}
	if err := h.reservePipe(forward("u2", "k3")); err != nil {
		t.Fatalf("another user is refused by u1's budget: %v", err)
	}
	if err := h.reservePipe(public()); err != nil {
		t.Fatalf("public route: %v", err)
	}
	if err := h.reservePipe(public()); err != nil {
		t.Fatalf("second public route: %v", err)
	}
	if err := h.reservePipe(public()); !errors.Is(err, errPublicStreamLimit) {
		t.Fatalf("third public route: %v, want the public budget", err)
	}
	if err := h.reservePipe(forward("u3", "k4")); err != nil {
		t.Fatalf("a full public budget refuses a user stream: %v", err)
	}

	h.releasePipe(first)
	if err := h.reservePipe(forward("u1", "k5")); err != nil {
		t.Fatalf("released user budget not freed: %v", err)
	}
	if got := refusalOfBudget(errPublicStreamLimit); got != refusePublicStreamLimit {
		t.Fatalf("refusal code %q", got)
	}
}

// TestDeviceBudget: one requester device is limited even across users.
func TestDeviceBudget(t *testing.T) {
	r := &Relay{cfg: Config{MaxStreamsPerMachine: 100, MaxStreamsPerUserPerMachine: 10, MaxStreamsPerDevicePerMachine: 1, MaxPublicStreamsPerMachine: 10}}
	h := newHub(r)
	if err := h.reservePipe(&pipe{machineID: "m", userID: "u1", keyID: "dev", kind: controlv1.StreamHeader_KIND_SSH}); err != nil {
		t.Fatal(err)
	}
	if err := h.reservePipe(&pipe{machineID: "m", userID: "u2", keyID: "dev", kind: controlv1.StreamHeader_KIND_SSH}); !errors.Is(err, errDeviceStreamLimit) {
		t.Fatalf("second stream of the device: %v", err)
	}
}
