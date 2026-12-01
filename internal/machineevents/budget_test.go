package machineevents

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestServicesChangedHasItsOwnBudget: services_changed is admitted up to 1000 a minute while the other P5 events stay
// at 60, and a full budget of one type does not block the other (P5, 2026-12-02).
func TestServicesChangedHasItsOwnBudget(t *testing.T) {
	d := &Dispatcher{}
	other := db.BridgeOutbox{Payload: []byte(`{"type":"machine.addresses_changed"}`)}
	svc := db.BridgeOutbox{Payload: []byte(`{"type":"machine.services_changed"}`)}

	for i := 0; i < PortalPerMinute; i++ {
		if !d.admit(other) {
			t.Fatalf("other event %d refused within its budget", i)
		}
	}
	if d.admit(other) {
		t.Fatal("other events exceeded 60 a minute")
	}
	if !d.admit(svc) {
		t.Fatal("a full other budget blocked services_changed")
	}
	for i := 1; i < ServicesChangedPerMinute; i++ {
		if !d.admit(svc) {
			t.Fatalf("services_changed %d refused within 1000 a minute", i)
		}
	}
	if d.admit(svc) {
		t.Fatal("services_changed exceeded 1000 a minute")
	}
}
