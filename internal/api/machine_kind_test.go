package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
)

// TestLabKindPreviewAndApproval covers the kind decision of PROTOCOL.md 12.1a: the preview lists the
// current administrator chains for a LAB genesis, a non-admin cannot choose LAB, and approval with the
// admin chains as genesis signers stores the machine as LAB and returns the signers with names.
func TestLabKindPreviewAndApproval(t *testing.T) {
	f := newFixture(t)
	_, pubB64 := machineKey(t)
	_, noise := machineKey(t)
	r := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": "lab-edge", "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": noise,
	}, nil)
	f.expect(r, http.StatusCreated, "method A create")
	var enr struct {
		ID       string `json:"id"`
		UserCode string `json:"userCode"`
	}
	mustJSON(t, r.body, &enr)

	preview := "/api/v1/enrollments/by-code/" + enr.UserCode + "?kind=LAB"
	expectProblem(t, f.call("GET", preview, "owner", nil), http.StatusForbidden, "admin_required")

	r = f.call("GET", preview, "admin", nil)
	f.expect(r, http.StatusOK, "lab preview")
	var pv struct {
		Kind    string `json:"kind"`
		Signers []struct {
			UserID    string `json:"userId"`
			Name      string `json:"name"`
			RootKeyID string `json:"chainRootKeyId"`
		} `json:"signers"`
		Words string `json:"signerChainWords"`
	}
	mustJSON(t, r.body, &pv)
	if pv.Kind != "LAB" || len(pv.Signers) != 1 || pv.Signers[0].UserID != f.users["admin"].id.String() {
		t.Fatalf("lab preview signers %s", r.body)
	}
	if pv.Signers[0].Name != "admin" || pv.Signers[0].RootKeyID == "" || pv.Words == "" {
		t.Fatalf("lab preview lacks names, roots or words: %s", r.body)
	}

	// The admin signs the LAB genesis with the pinned admin chain and approves it.
	u := f.users["admin"]
	genesis := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: enr.ID, MachineKeyID: keyIDOfB64(t, pubB64), NoiseKeyID: testNoiseKeyID,
		OwnerUserID: u.id.String(), Version: 1, PrevHash: "", Kind: "LAB",
		Signers:       []policy.SignerChain{chainOf(u)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
	r = f.call("POST", "/api/v1/enrollments/"+enr.ID+"/approve", "admin", map[string]any{
		"userCode": enr.UserCode, "genesisPolicy": f.signEd(u, genesis), "kind": "LAB",
		"machineLink": f.machineLink("admin", pubB64, noise, "lab-edge"),
	})
	f.expect(r, http.StatusCreated, "approve as lab")
	var out struct {
		Kind    string `json:"kind"`
		Signers []struct {
			Name string `json:"name"`
		} `json:"signers"`
	}
	mustJSON(t, r.body, &out)
	if out.Kind != "LAB" || len(out.Signers) != 1 || out.Signers[0].Name != "admin" {
		t.Fatalf("approval response %s", r.body)
	}
}

// TestMachineLinkStoredInOwnerChain covers the MACHINE device link of PROTOCOL.md 12.1a: a link from the
// owner's chain at the position the replayed chain gives is stored as a MACHINE entry, and it is
// listed with the owner's keys without becoming a signer.
func TestMachineLinkStoredInOwnerChain(t *testing.T) {
	f := newFixture(t)
	machinePriv, pubB64 := machineKey(t)
	_ = machinePriv
	noise := policy.EncodeBase64URL(make([]byte, 32))
	r := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": "linked", "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": noise,
	}, nil)
	f.expect(r, http.StatusCreated, "method A create")
	var enr struct {
		ID       string `json:"id"`
		UserCode string `json:"userCode"`
	}
	mustJSON(t, r.body, &enr)

	u := f.users["owner"]
	// The owner's chain has one link (the root). The next link is chainSeq 1 after its head.
	list := f.call("GET", "/api/v1/device-keys", "owner", nil)
	f.expect(list, http.StatusOK, "device keys")
	var keys struct {
		Items []struct {
			Links []policy.Envelope `json:"links"`
		} `json:"items"`
	}
	mustJSON(t, list.body, &keys)
	if len(keys.Items) == 0 || len(keys.Items[0].Links) == 0 {
		t.Fatalf("device keys without links: %s", list.body)
	}
	rootRaw, err := policy.DecodeBase64URL(keys.Items[0].Links[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: 1, PrevHash: policy.HashBase64URL(rootRaw),
		NewKey:   policy.SignerRef{KeyID: keyIDOfB64(t, pubB64), Type: "ed25519", PublicKey: pubB64},
		NoiseKey: noise, Label: "linked", Kind: policy.KindMachine,
	}
	linkEnv := f.signEd(u, link)

	genesis := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: enr.ID, MachineKeyID: keyIDOfB64(t, pubB64), NoiseKeyID: testNoiseKeyID,
		OwnerUserID: u.id.String(), Version: 1, PrevHash: "", Kind: "PERSONAL",
		Signers:       []policy.SignerChain{chainOf(u)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
	r = f.call("POST", "/api/v1/enrollments/"+enr.ID+"/approve", "owner", map[string]any{
		"userCode": enr.UserCode, "genesisPolicy": f.signEd(u, genesis), "machineLink": linkEnv,
	})
	f.expect(r, http.StatusCreated, "approve with machine link")

	list = f.call("GET", "/api/v1/device-keys", "owner", nil)
	f.expect(list, http.StatusOK, "device keys after link")
	var after struct {
		Items []struct {
			Kind     string `json:"kind"`
			ChainSeq int    `json:"chainSeq"`
		} `json:"items"`
	}
	mustJSON(t, list.body, &after)
	found := false
	for _, it := range after.Items {
		if it.Kind == "MACHINE" && it.ChainSeq == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no MACHINE entry at chainSeq 1: %s", list.body)
	}
}
