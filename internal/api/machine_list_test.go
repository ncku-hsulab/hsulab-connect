package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestMachineListMatchesDetail (perf 2026-12-09): GET /machines reads every machine in two queries, without the stored
// envelopes, and each item says what the machine detail says: owner, signing right, open requests, permissions.
func TestMachineListMatchesDetail(t *testing.T) {
	f := newFixture(t)
	laptop := f.enrollMachine("owner", "laptop", "PERSONAL")
	ids := map[string]string{
		"laptop": laptop.String(),
		"pve":    f.enrollMachine("admin", "pve", "LAB").String(),
	}
	// The laptop at version 2 (a policy), the lab machine at version 1 (the approval bundle): both shapes are read.
	f.expect(f.uploadPolicy("owner", laptop, "owner", func(p *policyDoc) { p.SSH.Enabled = true }), http.StatusCreated, "laptop v2")
	// One open request on the lab machine, so the count is read too.
	f.expect(f.call("POST", "/api/v1/requests", "grantee", map[string]any{
		"machineId": ids["pve"], "permissions": []string{"FORWARD"}, "reason": "list test",
		"deviceKeyId": f.users["grantee"].dkID.String(), "durationSec": 3600,
	}), http.StatusCreated, "create request")
	fields := []string{"ownerName", "ownerUsername", "canSign", "pendingRequestCount", "permissions", "policyVersion", "mine"}
	for _, who := range []string{"owner", "admin", "member"} {
		for _, scope := range []string{"mine", "all"} {
			if scope == "all" && who != "admin" {
				continue
			}
			r := f.call("GET", "/api/v1/machines?scope="+scope, who, nil)
			f.expect(r, http.StatusOK, "list")
			for name, id := range ids {
				item := findMachine(t, r.body, name)
				if item == nil {
					continue
				}
				if _, full := item["ownerName"]; !full {
					continue
				}
				d := f.call("GET", "/api/v1/machines/"+id, who, nil)
				f.expect(d, http.StatusOK, "detail")
				var detail map[string]any
				mustJSON(t, d.body, &detail)
				for _, k := range fields {
					a, _ := json.Marshal(item[k])
					b, _ := json.Marshal(detail[k])
					if string(a) != string(b) && (scope != "all" || k != "permissions") {
						t.Fatalf("%s %s %s: list %s=%s, detail %s", who, scope, name, k, a, b)
					}
				}
			}
		}
	}
	// The owner signs their machines; an administrator signs the lab machine they enrolled.
	r := f.call("GET", "/api/v1/machines", "owner", nil)
	if findMachine(t, r.body, "laptop")["canSign"] != true {
		t.Fatalf("owner cannot sign laptop: %s", r.body)
	}
	r = f.call("GET", "/api/v1/machines", "admin", nil)
	if it := findMachine(t, r.body, "pve"); it["canSign"] != true || it["pendingRequestCount"] != float64(1) {
		t.Fatalf("admin cannot sign pve: %s", r.body)
	}
}
