package api_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestSSHRequestIsAnsweredByShare (PROTOCOL.md 12.32): a request for SSH takes the requester's share, new or the one they
// have, and nothing beyond the request and what that share gave.
func TestSSHRequestIsAnsweredByShare(t *testing.T) {
	in := func(d time.Duration) *policy.Timestamp {
		at := policy.NewTimestamp(time.Now().Add(d))
		return &at
	}
	type want struct {
		status int
		code   string
	}
	ok := want{status: http.StatusOK}
	mismatch := want{http.StatusUnprocessableEntity, "grant_mismatch"}
	for name, tc := range map[string]struct {
		// held is the share the person has; nil for none.
		held     *policy.Grant
		perms    []string
		accounts []string
		give     policy.Grant
		want     want
	}{
		"new share":            {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(50 * time.Minute)}, want: ok},
		"no account asked":     {give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"bob"}, ExpiresAt: in(50 * time.Minute)}, want: ok},
		"services left out":    {perms: []string{"FORWARD", "SSH"}, accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(50 * time.Minute)}, want: ok},
		"names no account":     {give: policy.Grant{Permissions: []string{"SSH"}, ExpiresAt: in(50 * time.Minute)}, want: mismatch},
		"another account":      {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"root"}, ExpiresAt: in(50 * time.Minute)}, want: mismatch},
		"one account too many": {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice", "root"}, ExpiresAt: in(50 * time.Minute)}, want: mismatch},
		"services not asked":   {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"FORWARD", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(50 * time.Minute)}, want: mismatch},
		"too long":             {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(2 * time.Hour)}, want: mismatch},
		"without an end":       {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"}}, want: mismatch},
		"for one device":       {accounts: []string{"alice"}, give: policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"}, DeviceKey: "own", ExpiresAt: in(50 * time.Minute)}, want: want{http.StatusUnprocessableEntity, "grant_device_bound"}},
		"no SSH":               {give: policy.Grant{Permissions: []string{"VIEW"}, ExpiresAt: in(50 * time.Minute)}, want: want{http.StatusUnprocessableEntity, "grant_missing"}},
		"added to a share": {
			held:     &policy.Grant{Permissions: []string{"VIEW", "FORWARD"}, ExpiresAt: in(48 * time.Hour)},
			accounts: []string{"alice"},
			give:     policy.Grant{Permissions: []string{"VIEW", "FORWARD", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(47 * time.Hour)}, want: ok,
		},
		"longer than the share and the request": {
			held:     &policy.Grant{Permissions: []string{"VIEW", "FORWARD"}, ExpiresAt: in(48 * time.Hour)},
			accounts: []string{"alice"},
			give:     policy.Grant{Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(72 * time.Hour)}, want: mismatch,
		},
		"a second account beside the first": {
			held:     &policy.Grant{Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(20 * time.Minute)},
			accounts: []string{"bob"},
			give:     policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice", "bob"}, ExpiresAt: in(50 * time.Minute)}, want: ok,
		},
		"only what they had": {
			held:     &policy.Grant{Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(20 * time.Minute)},
			accounts: []string{"bob"},
			give:     policy.Grant{Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"}, ExpiresAt: in(50 * time.Minute)}, want: mismatch,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			grantee := f.users["grantee"]
			who := policy.Grantee{Type: "user", ID: grantee.id.String(), ChainRootKeyID: policy.KeyIDFor(grantee.pub)}
			if tc.give.DeviceKey != "" {
				tc.give.DeviceKey = policy.KeyIDFor(grantee.pub)
			}
			gpu := f.enrollMachine("owner", "gpu-"+uuid.NewString()[:8], "PERSONAL")
			give := tc.give
			give.ID, give.Grantee = uuid.NewString(), who
			if give.SSHAccounts == nil {
				give.SSHAccounts = []string{}
			}
			// A personal machine is visible only once something is shared.
			held := policy.Grant{Permissions: []string{"VIEW"}, ExpiresAt: in(10 * time.Minute)}
			if tc.held != nil {
				held = *tc.held
			}
			held.ID, held.Grantee = give.ID, who
			if held.SSHAccounts == nil {
				held.SSHAccounts = []string{}
			}
			f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, held) }), http.StatusCreated, "share")
			perms := tc.perms
			if perms == nil {
				perms = []string{"SSH"}
			}
			r := f.call("POST", "/api/v1/requests", "grantee", map[string]any{
				"machineId": gpu.String(), "permissions": perms, "sshAccounts": tc.accounts, "reason": "train",
				"deviceKeyId": grantee.dkID.String(), "durationSec": 3600,
			})
			f.expect(r, http.StatusCreated, "request")
			var req struct {
				ID string `json:"id"`
			}
			mustJSON(t, r.body, &req)
			r = f.call("POST", "/api/v1/requests/"+req.ID+"/approve", "owner", map[string]any{
				"policy": f.buildApproval("owner", gpu, func(p *policyDoc) {
					p.Grants = slices.DeleteFunc(p.Grants, func(g policy.Grant) bool { return g.ID == give.ID })
					p.Grants = append(p.Grants, give)
				}),
			})
			if tc.want.code != "" {
				expectProblem(t, r, tc.want.status, tc.want.code)
				return
			}
			f.expect(r, tc.want.status, "approve")
			var got struct {
				Status  string `json:"status"`
				GrantID string `json:"grantId"`
			}
			mustJSON(t, r.body, &got)
			if got.Status != "APPROVED" || got.GrantID != give.ID {
				t.Fatalf("approved = %+v, want grant %s", got, give.ID)
			}
		})
	}
}
