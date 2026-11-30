package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// uploadPolicy builds the next version from the current draft, lets mutate change it, signs it with
// signer's chain key and posts it as name.
func (f *fixture) uploadPolicy(name string, machineID uuid.UUID, signer string, mutate func(*policy.MachinePolicy)) response {
	f.t.Helper()
	version, head, doc := f.draftOf(name, machineID)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	if mutate != nil {
		mutate(&doc)
	}
	env := f.signEd(f.users[signer], doc)
	return f.call("POST", "/api/v1/machines/"+machineID.String()+"/policy", name, env)
}

// findMachine returns the item with name from a machines list body.
func findMachine(t *testing.T, raw []byte, name string) map[string]any {
	t.Helper()
	var list struct {
		Items []map[string]any `json:"items"`
	}
	mustJSON(t, raw, &list)
	for _, it := range list.Items {
		if it["name"] == name {
			return it
		}
	}
	return nil
}

// problemCode extracts the stable code of a problem response.
func problemCode(t *testing.T, r response) string {
	t.Helper()
	var p struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatalf("problem body %s: %v", r.body, err)
	}
	return p.Code
}

func expectProblem(t *testing.T, r response, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d (code %s); body %s", r.status, status, code, r.body)
	}
	if code != "" && problemCode(t, r) != code {
		t.Fatalf("code %q, want %q; body %s", problemCode(t, r), code, r.body)
	}
	if !strings.Contains(r.header.Get("Content-Type"), "application/problem+json") && status >= 400 {
		t.Fatalf("content type %q, want problem+json", r.header.Get("Content-Type"))
	}
}

// policyDoc is the machine policy document type used by the tests.
type policyDoc = policy.MachinePolicy

// grantDoc builds a grant for a user or role with VIEW and FORWARD.
// grantDoc builds a grant to a user (root is the user's chain root key ID) or to a role (root "").
func grantDoc(granteeID, kind, root string, perms ...string) policy.Grant {
	if len(perms) == 0 {
		perms = []string{"VIEW", "FORWARD"}
	}
	return policy.Grant{
		ID:          uuid.New().String(),
		Grantee:     policy.Grantee{Type: kind, ID: granteeID, ChainRootKeyID: root},
		Permissions: perms,
		SSHAccounts: []string{},
	}
}

var _ = http.StatusOK

// nextEnvelope returns a valid next version signed by signer, for posting as another caller.
func (f *fixture) nextEnvelope(machineID uuid.UUID, signer string) policy.Envelope {
	f.t.Helper()
	version, head, doc := f.draftOf(signer, machineID)
	doc.Version = uint64(version)
	doc.PrevHash = head
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	return f.signEd(f.users[signer], doc)
}
