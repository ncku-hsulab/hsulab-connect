package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestRevokedSSHGrantEndsTerminalKeys checks that a grantee who loses an SSH grant on a machine has their live browser
// terminals on that machine revoked with reason rights_reduced (PROTOCOL.md 12.8). A grantee with only a VIEW grant on
// the same machine keeps theirs: losing VIEW does not change SSH.
func TestRevokedSSHGrantEndsTerminalKeys(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu-terminal", "PERSONAL")
	grantee, member := f.users["grantee"], f.users["member"]
	sshGrant := grantDoc(grantee.id.String(), "user", policy.KeyIDFor(grantee.pub), "VIEW", "SSH")
	viewGrant := grantDoc(member.id.String(), "user", policy.KeyIDFor(member.pub), "VIEW")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, sshGrant, viewGrant) }),
		http.StatusCreated, "share")

	seed := func(user, tag string) {
		t.Helper()
		keyID := "sha256:" + strings.Repeat(tag, 64)
		if _, err := f.st.Pool().Exec(f.t.Context(), `INSERT INTO terminal_keys
			(user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document, issued_at, open_until, expires_at)
			VALUES ($1, $2, $3, $4, $4, 'terminal', $5, $6, '\x00', now(), now() + interval '10 minutes', now() + interval '1 hour')`,
			user, gpu, keyID, []byte(strings.Repeat(tag, 32)), "sid-"+tag, "sha256:"+strings.Repeat("e", 64)); err != nil {
			t.Fatal(err)
		}
	}
	seed(grantee.id.String(), "a")
	seed(member.id.String(), "c")

	f.expect(f.call("POST", "/api/v1/machines/"+gpu.String()+"/grants/"+sshGrant.ID+"/revoke", "grantee", nil), http.StatusOK, "grantee revokes SSH grant")
	var reason *string
	if err := f.st.Pool().QueryRow(f.t.Context(),
		`SELECT revoke_reason FROM terminal_keys WHERE user_id = $1`, grantee.id).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil || *reason != "rights_reduced" {
		t.Fatalf("grantee's terminal key: revoke_reason %v", reason)
	}
	var live int
	if err := f.st.Pool().QueryRow(f.t.Context(),
		`SELECT count(*) FROM terminal_keys WHERE user_id = $1 AND revoked_at IS NULL`, member.id).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 1 {
		t.Fatalf("a VIEW-only grantee's terminal key was revoked")
	}
}

// TestPolicyDroppingSSHGrantEndsTerminalKeys checks the same rule for a grant removed by a new signed policy: the
// grantee's terminal keys on that machine end with reason rights_reduced.
func TestPolicyDroppingSSHGrantEndsTerminalKeys(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu-policy", "PERSONAL")
	grantee := f.users["grantee"]
	sshGrant := grantDoc(grantee.id.String(), "user", policy.KeyIDFor(grantee.pub), "VIEW", "SSH")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { p.Grants = append(p.Grants, sshGrant) }),
		http.StatusCreated, "share with SSH")
	if _, err := f.st.Pool().Exec(f.t.Context(), `INSERT INTO terminal_keys
		(user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document, issued_at, open_until, expires_at)
		VALUES ($1, $2, $3, $4, $4, 'terminal', 'sid-grantee', $5, '\x00', now(), now() + interval '10 minutes', now() + interval '1 hour')`,
		grantee.id, gpu, "sha256:"+strings.Repeat("d", 64), []byte(strings.Repeat("d", 32)), "sha256:"+strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) { p.Grants = []policy.Grant{} }), http.StatusCreated, "drop the grant")
	var reason *string
	if err := f.st.Pool().QueryRow(f.t.Context(), `SELECT revoke_reason FROM terminal_keys WHERE user_id = $1`, grantee.id).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil || *reason != "rights_reduced" {
		t.Fatalf("terminal key after the policy dropped the SSH grant: revoke_reason %v", reason)
	}
}

// TestCLIResetLeavesTerminalKeys: a reset whose root is a CLI key is refused (M3), so the owner's live browser terminal
// keys stay live. A chain reset that does end them is a passkey reset (PROTOCOL.md 12.8).
func TestCLIResetLeavesTerminalKeys(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu-reset", "PERSONAL")
	owner := f.users["owner"]
	if _, err := f.st.Pool().Exec(f.t.Context(), `INSERT INTO terminal_keys
		(user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document, issued_at, open_until, expires_at)
		VALUES ($1, $2, $3, $4, $4, 'terminal', 'sid-owner-reset', $5, '\x00', now(), now() + interval '10 minutes', now() + interval '1 hour')`,
		owner.id, gpu, "sha256:"+strings.Repeat("f", 64), []byte(strings.Repeat("f", 32)), "sha256:"+strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	root := newRootEnvelope(t, f, "owner")
	fresh := func(m map[string]any) { m["auth_time"] = time.Now().Unix() }
	r := f.callWith("POST", "/api/v1/device-keys/reset", "", map[string]any{"root": root},
		map[string]string{"Authorization": "Bearer " + f.token("owner", fresh)})
	expectProblem(t, r, http.StatusForbidden, "passkey_root_required")

	var reason *string
	if err := f.st.Pool().QueryRow(f.t.Context(), `SELECT revoke_reason FROM terminal_keys WHERE user_id = $1`, owner.id).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != nil {
		t.Fatalf("owner's terminal key after a refused reset: revoke_reason %v, want none", *reason)
	}
}
