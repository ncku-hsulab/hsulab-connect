package logstate

import "testing"

// TestTrackerLogsRunsNotRepeats: the first failure of a run is new, repeats are not, a different failure is new
// again, and recovery ends the run once.
func TestTrackerLogsRunsNotRepeats(t *testing.T) {
	var tr Tracker
	if !tr.Fail("feed", "down") {
		t.Fatal("first failure must be logged")
	}
	for i := 0; i < 5; i++ {
		if tr.Fail("feed", "down") {
			t.Fatal("a repeat must not be logged again")
		}
	}
	if !tr.Fail("feed", "other") {
		t.Fatal("a different failure starts a new run")
	}
	if !tr.Recover("feed") {
		t.Fatal("recovery after a run is logged once")
	}
	if tr.Recover("feed") {
		t.Fatal("recovery without a run is not logged")
	}
	if !tr.Fail("feed", "down") {
		t.Fatal("after recovery a failure is new again")
	}
	if !tr.Fail("uplink", "down") {
		t.Fatal("keys are independent")
	}
}
