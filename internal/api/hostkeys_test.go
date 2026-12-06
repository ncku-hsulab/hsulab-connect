package api_test

import (
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// TestHostKeysReturnStoredEnvelope: the host-keys answer carries the machine-signed envelope as stored, next
// to the verified payload; without an envelope it is not found (PROTOCOL.md 12.1, I5).
func TestHostKeysReturnStoredEnvelope(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	missing := f.call("GET", "/api/v1/machines/"+gpu.String()+"/ssh-host-keys", "owner", nil)
	f.expect(missing, http.StatusNotFound, "no host keys yet")
	var problem struct {
		Code string `json:"code"`
	}
	mustJSON(t, missing.body, &problem)
	if problem.Code != "host_keys_not_reported" {
		t.Fatalf("no host keys yet: code %q, want host_keys_not_reported", problem.Code)
	}

	payload := []byte(`{"hostKeys":[{"algorithm":"ssh-ed25519","publicKey":"ssh-ed25519 AAAA"}],"issuedAt":"2026-11-29T00:00:00Z","machineId":"` + gpu.String() + `","type":"hsulab.host-keys/1"}`)
	envelope := []byte(`{"payload":"e30","signatures":[]}`)
	if _, err := f.st.Queries().SetHostKeys(t.Context(), db.SetHostKeysParams{ID: gpu, HostKeys: payload, HostKeysEnvelope: envelope}); err != nil {
		t.Fatal(err)
	}
	res := f.call("GET", "/api/v1/machines/"+gpu.String()+"/ssh-host-keys", "owner", nil)
	f.expect(res, http.StatusOK, "host keys")
	var out struct {
		Type     string `json:"type"`
		Envelope struct {
			Payload string `json:"payload"`
		} `json:"envelope"`
	}
	mustJSON(t, res.body, &out)
	if out.Type != "hsulab.host-keys/1" || out.Envelope.Payload != "e30" {
		t.Fatalf("host keys answer = %s", res.body)
	}
}
