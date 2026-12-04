package api_test

import (
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// automationEvent is one queued connect.automation_signed event.
type automationEvent struct {
	ID        string         `json:"id"`
	Recipient string         `json:"recipient"`
	Data      map[string]any `json:"data"`
}

func automationEvents(t *testing.T, f *fixture) []automationEvent {
	t.Helper()
	rows, err := f.st.Pool().Query(t.Context(), "SELECT payload FROM bridge_outbox WHERE id LIKE 'connect.automation_signed:%' ORDER BY created_at, id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []automationEvent
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var ev automationEvent
		mustJSON(t, raw, &ev)
		out = append(out, ev)
	}
	return out
}

// TestAutomationSignedNotice: every accepted upload signed by a chain key of an automation account queues
// connect.automation_signed to that account, keyed by the payload hash; a person's uploads queue none.
func TestAutomationSignedNotice(t *testing.T) {
	f := newFixture(t)
	// Two automation accounts: one adds a device, the other enrolls a machine and uploads a policy version. The
	// fixture's helpers place both links at chainSeq 1, so each account takes one.
	linker, enroller := f.users["member"], f.users["grantee"]
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET automation = true WHERE id = ANY($1)", []string{linker.id.String(), enroller.id.String()}); err != nil {
		t.Fatal(err)
	}

	// A person's link, enrollment and policy queue nothing.
	personal := f.enrollMachine("owner", "person-box", "PERSONAL")
	f.expect(f.uploadPolicy("owner", personal, "owner", addService("web", 8080)), http.StatusCreated, "person's policy")
	addPhone(t, f, f.users["admin"])
	if evs := automationEvents(t, f); len(evs) != 0 {
		t.Fatalf("a person's uploads queued %v", evs)
	}

	addPhone(t, f, linker)
	machine := f.enrollMachine("grantee", "ci-runner", "PERSONAL")
	f.expect(f.uploadPolicy("grantee", machine, "grantee", addService("web", 8080)), http.StatusCreated, "automation policy")
	evs := automationEvents(t, f)
	kinds := map[string]automationEvent{}
	for _, ev := range evs {
		if ev.Data["deviceLabel"] != "laptop" {
			t.Fatalf("deviceLabel %v", ev.Data["deviceLabel"])
		}
		kind, _ := ev.Data["documentKind"].(string)
		kinds[kind] = ev
	}
	if len(evs) != 3 || len(kinds) != 3 {
		t.Fatalf("events %v, want a link, an approval and a policy", evs)
	}
	if ev, ok := kinds[policy.TypeDeviceLink]; !ok || ev.Recipient != linker.id.String() || ev.Data["machineName"] != nil {
		t.Fatalf("device link event %v", ev)
	}
	for _, kind := range []string{policy.TypeEnrollmentApproval, policy.TypeMachinePolicy} {
		ev, ok := kinds[kind]
		if !ok || ev.Recipient != enroller.id.String() || ev.Data["machineName"] != "ci-runner" {
			t.Fatalf("%s event %v", kind, ev)
		}
	}
	// The ID is the topic and the payload hash, so the same document is announced once.
	var stored []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT link_envelope FROM user_device_keys WHERE user_id = $1 AND chain_seq = 1", linker.id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	env, err := policy.DecodeEnvelope(stored)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := kinds[policy.TypeDeviceLink].ID, "connect.automation_signed:"+policy.HashBase64URL(payload); got != want {
		t.Fatalf("event id %q, want %q", got, want)
	}
}
