package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// requesterDeviceWire is the requesterDevice block of an AccessRequest (PROTOCOL.md 12.1a).
type requesterDeviceWire struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
	Words     string `json:"words"`
	Label     string `json:"label"`
}

// TestRequesterDeviceIsBoundAndVerified: a request names its device key; the read model and the approver's
// notification carry it; an approval that binds another key is refused as device_key_mismatch; a matching
// approval reports grantEndsAt.
func TestRequesterDeviceIsBoundAndVerified(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("admin", "lab1", "LAB")
	grantee := f.users["grantee"]

	r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": gpu.String(), "permissions": []string{"FORWARD"}, "reason": "train job",
		"deviceKeyId": grantee.dkID.String(), "durationSec": 3600,
	})
	f.expect(r, http.StatusCreated, "create request")
	var req struct {
		ID              string              `json:"id"`
		RequesterDevice requesterDeviceWire `json:"requesterDevice"`
		GrantEndsAt     *string             `json:"grantEndsAt"`
	}
	mustJSON(t, r.body, &req)
	wantWords := strings.Join(wordlist.Fingerprint(grantee.pub), " ")
	if req.RequesterDevice.KeyID != policy.KeyIDFor(grantee.pub) ||
		req.RequesterDevice.PublicKey != policy.EncodeBase64URL(grantee.pub) ||
		req.RequesterDevice.Words != wantWords || len(strings.Fields(wantWords)) != wordlist.FingerprintWords ||
		req.RequesterDevice.Label == "" {
		t.Fatalf("requesterDevice = %+v", req.RequesterDevice)
	}
	if req.GrantEndsAt != nil {
		t.Fatalf("pending request has grantEndsAt %s", *req.GrantEndsAt)
	}

	// The notification to the approver carries the same device.
	var payload []byte
	if err := f.st.Pool().QueryRow(context.Background(),
		"SELECT payload FROM bridge_outbox WHERE channel = 'notify' AND id = $1",
		"connect.access_request:"+req.ID+":"+f.users["admin"].id.String()).Scan(&payload); err != nil {
		t.Fatalf("approver notification: %v", err)
	}
	var ev struct {
		Data struct {
			RequesterDevice requesterDeviceWire `json:"requesterDevice"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil || ev.Data.RequesterDevice != req.RequesterDevice {
		t.Fatalf("notify requesterDevice = %+v (%v): %s", ev.Data.RequesterDevice, err, payload)
	}

	expires := policy.NewTimestamp(time.Now().Add(time.Hour))
	approve := func(deviceKey string) (int, []byte) {
		t.Helper()
		body := map[string]any{"policy": f.buildApproval("admin", gpu, func(p *policyDoc) {
			p.Grants = append(p.Grants, policy.Grant{
				ID:          uuid.NewString(),
				Grantee:     policy.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)},
				Permissions: []string{"FORWARD"}, SSHAccounts: []string{}, DeviceKey: deviceKey, ExpiresAt: &expires,
			})
		})}
		res := f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "admin", body)
		return res.status, res.body
	}

	// A grant that binds another device key is refused as a whole.
	if status, raw := approve(policy.KeyIDFor(f.users["member"].pub)); status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "device_key_mismatch") {
		t.Fatalf("other device key: %d %s", status, raw)
	}

	// The grant bound to exactly the requested key approves, and the read model reports its end.
	status, raw := approve(policy.KeyIDFor(grantee.pub))
	if status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, raw)
	}
	var approved struct {
		Status      string  `json:"status"`
		GrantEndsAt *string `json:"grantEndsAt"`
	}
	mustJSON(t, raw, &approved)
	if approved.Status != "APPROVED" || approved.GrantEndsAt == nil {
		t.Fatalf("approved read model: %s", raw)
	}
	end, err := time.Parse(time.RFC3339Nano, *approved.GrantEndsAt)
	if err != nil || end.Sub(expires.Time).Abs() > time.Second {
		t.Fatalf("grantEndsAt %s, want about %s", *approved.GrantEndsAt, expires.Time)
	}
}

// TestByCodeShowsRequesterAndCertNotOfferedIsFree: a method A enrollment keeps the hostname and OS the machine
// reported and the address the server saw, and the by-code preview shows them. A machine without Portal
// certificates answers 409 portal_cert_not_offered on every call, and those calls use no signing quota.
func TestByCodeShowsRequesterAndCertNotOfferedIsFree(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	_, pubB64 := machineKey(t)
	r := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": "edge-a", "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": policy.EncodeBase64URL(make([]byte, 32)),
		"hostname": "edge-a.lab.example", "os": "Debian GNU/Linux 13",
	}, nil)
	f.expect(r, http.StatusCreated, "method A create")
	var enr struct {
		UserCode  string    `json:"userCode"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	mustJSON(t, r.body, &enr)
	r = f.call("GET", "/api/v1/enrollments/by-code/"+enr.UserCode+"?kind=PERSONAL", "owner", nil)
	f.expect(r, http.StatusOK, "by-code preview")
	var pv struct {
		Requester struct {
			Hostname *string `json:"hostname"`
			OS       *string `json:"os"`
			IP       *string `json:"ip"`
		} `json:"requester"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	mustJSON(t, r.body, &pv)
	if pv.Requester.Hostname == nil || *pv.Requester.Hostname != "edge-a.lab.example" ||
		pv.Requester.OS == nil || *pv.Requester.OS != "Debian GNU/Linux 13" || pv.Requester.IP == nil || *pv.Requester.IP == "" {
		t.Fatalf("requester = %s", r.body)
	}
	if pv.ExpiresAt.IsZero() || !pv.ExpiresAt.Equal(enr.ExpiresAt) {
		t.Fatalf("preview ends at %s, the code at %s", pv.ExpiresAt, enr.ExpiresAt)
	}

	// A self-reported hostname that is not a DNS name is refused.
	_, pubB64 = machineKey(t)
	expectProblem(t, f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": "edge-b", "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": policy.EncodeBase64URL(make([]byte, 32)),
		"hostname": "bad host name",
	}, nil), http.StatusUnprocessableEntity, "requester")

	gpu := f.enrollMachine("owner", "gpu2", "PERSONAL")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{
			"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["owner"].dkID.String(), "account": "owner",
		}), http.StatusConflict, "portal_cert_not_offered")
	}
}

// TestCodeLookupIsRateLimited (audit F10): one user may look up at most 10 codes a minute, so codes cannot be guessed.
func TestCodeLookupIsRateLimited(t *testing.T) {
	f := newFixture(t)
	for i := range 10 {
		r := f.call("GET", "/api/v1/enrollments/by-code/AAAAA-AAAA"+string(rune('A'+i)), "member", nil)
		expectProblem(t, r, http.StatusNotFound, "not_found")
	}
	expectProblem(t, f.call("GET", "/api/v1/enrollments/by-code/BBBBB-BBBBB", "member", nil), http.StatusTooManyRequests, "rate_limited")
	// Another user has their own budget.
	expectProblem(t, f.call("GET", "/api/v1/enrollments/by-code/BBBBB-BBBBB", "owner", nil), http.StatusNotFound, "not_found")
}
