package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestMethodAEnrollment: the machine starts without a token, polls with its secret, and gets the
// genesis policy and the signer chain fingerprint once the owner approves in the dashboard.
func TestMethodAEnrollment(t *testing.T) {
	f := newFixture(t)
	_, pubB64 := machineKey(t)
	_, noise := machineKey(t)
	r := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": "edge1", "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": noise,
	}, nil)
	f.expect(r, http.StatusCreated, "method A create")
	var enr struct {
		ID         string `json:"id"`
		UserCode   string `json:"userCode"`
		PollSecret string `json:"pollSecret"`
		MachineID  string `json:"machineId"`
	}
	mustJSON(t, r.body, &enr)
	if enr.UserCode == "" || enr.PollSecret == "" || enr.MachineID != enr.ID {
		t.Fatalf("create response %s", r.body)
	}

	poll := func(secret string) response {
		return f.callWith("GET", "/api/v1/enrollments/"+enr.ID, "", nil, map[string]string{"X-Enrollment-Secret": secret})
	}
	f.expect(poll(enr.PollSecret), http.StatusOK, "poll pending")
	expectProblem(t, poll("wrong-secret"), http.StatusNotFound, "not_found")

	// The owner approves with the user code and a genesis policy signed by the owner's chain.
	u := f.users["owner"]
	genesis := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: enr.ID, MachineKeyID: keyIDOfB64(t, pubB64), NoiseKeyID: keyIDOfB64(t, noise),
		OwnerUserID: u.id.String(),
		Version:     1, PrevHash: "", Kind: "PERSONAL",
		Signers:       []policy.SignerChain{chainOf(u)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
	env := f.approvalFor(u, genesis, f.machineLinkDoc("owner", pubB64, noise, "edge1"))
	r = f.call("POST", "/api/v1/enrollments/"+enr.ID+"/approve", "owner", map[string]any{
		"userCode": enr.UserCode, "approval": env,
	})
	f.expect(r, http.StatusCreated, "approve method A")
	var host int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT host_number FROM mesh_leases WHERE machine_id=$1", uuid.MustParse(enr.ID)).Scan(&host); err != nil || host < 256 {
		t.Fatalf("approved machine did not receive a lease: %d, %v", host, err)
	}

	var done struct {
		Status                 string         `json:"status"`
		Approval               map[string]any `json:"approval"`
		SignerChainFingerprint string         `json:"signerChainFingerprint"`
	}
	r = poll(enr.PollSecret)
	f.expect(r, http.StatusOK, "poll approved")
	mustJSON(t, r.body, &done)
	if done.Status != "APPROVED" || done.Approval == nil || len(done.SignerChainFingerprint) < 10 {
		t.Fatalf("approved poll %s", r.body)
	}
}

// TestMethodARateLimit: 10 creations per minute per address.
func TestMethodARateLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 10; i++ {
		_, pub := machineKey(t)
		_, noise := machineKey(t)
		f.expect(f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
			"name": "edge" + string(rune('a'+i)), "kind": "PERSONAL", "publicKey": pub, "noiseKey": noise,
		}, nil), http.StatusCreated, "create")
	}
	_, pub := machineKey(t)
	_, noise := machineKey(t)
	r := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{"name": "edgez", "kind": "PERSONAL", "publicKey": pub, "noiseKey": noise}, nil)
	expectProblem(t, r, http.StatusTooManyRequests, "rate_limited")
}

// TestRenameKeepsAliasAndNotifiesFeed: the owner renames, the old name resolves for 30 days, and a
// feed item records the change. Grantees cannot rename.
func TestRenameKeepsAliasAndNotifiesFeed(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.Grants = append(p.Grants, grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub)))
	}), http.StatusCreated, "share")

	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/rename", "grantee", map[string]any{"name": "gpu2"})
	expectProblem(t, r, http.StatusForbidden, "not_a_signer")

	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/rename", "owner", map[string]any{"name": "gpu2"})
	f.expect(r, http.StatusOK, "rename")

	r = f.call("GET", "/api/v1/machines/by-name?name=gpu1", "owner", nil)
	f.expect(r, http.StatusOK, "alias resolves")
	var got struct {
		ID             string  `json:"id"`
		RedirectedFrom *string `json:"redirectedFrom"`
	}
	mustJSON(t, r.body, &got)
	if got.ID != gpu.String() || got.RedirectedFrom == nil || *got.RedirectedFrom != "gpu1" {
		t.Fatalf("alias result %s", r.body)
	}
	// by-name answers with MachineDetail: the CLI verifies host keys against machineKey/machineKeyId and
	// needs grantId for tunnels (PROTOCOL.md 12.1a). A short view here left SSH with machine_key_unknown.
	var detail struct {
		MachineKey   string `json:"machineKey"`
		MachineKeyID string `json:"machineKeyId"`
		GrantID      string `json:"grantId"`
	}
	mustJSON(t, r.body, &detail)
	if detail.MachineKey == "" || detail.MachineKeyID == "" || detail.GrantID == "" {
		t.Fatalf("by-name lacks the MachineDetail keys: %s", r.body)
	}

	// The old name is reserved for new machines while the alias is valid.
	_, pub := machineKey(t)
	_, noise := machineKey(t)
	r = f.callWith("POST", "/api/v1/enrollments", "owner", nil, nil)
	_ = r
	r = f.call("POST", "/api/v1/enrollments", "owner", map[string]any{"name": "gpu1", "kind": "PERSONAL", "publicKey": pub, "noiseKey": noise})
	expectProblem(t, r, http.StatusConflict, "machine_name_recent")
	_ = noise

	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM feed_items WHERE kind = 'machine_renamed' AND machine_id = $1", uuid.MustParse(gpu.String())).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rename feed items %d err %v", n, err)
	}
}
