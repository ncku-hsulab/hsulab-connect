package api_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestSSHCertificates checks the principals from the signed accountMap, the 8 h lifetime, the key ID
// format, and that administrators without a grant get nothing.
func TestSSHCertificates(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")

	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}

	// With no account map entry the owner logs in as the same-name account (PROTOCOL.md 12.5).
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert, no map")
	r := f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["owner"].dkID.String(), "account": "owner"})
	f.expect(r, http.StatusOK, "same-name certificate")
	var same struct {
		Principals []string `json:"principals"`
	}
	mustJSON(t, r.body, &same)
	if len(same.Principals) != 1 || same.Principals[0] != "owner" {
		t.Fatalf("same-name principals %v", same.Principals)
	}
	if _, err := f.st.Pool().Exec(t.Context(), `UPDATE machines SET sshd_status = '{"listening":false,"hostKeys":true,"accounts":[{"username":"owner","exists":false,"system":false}]}', sshd_status_at = now() WHERE id = $1`, gpu); err != nil {
		t.Fatal(err)
	}
	r = f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil)
	f.expect(r, http.StatusOK, "detail")
	var detail struct {
		SSHLogin struct {
			Accounts        []string `json:"accounts"`
			SameNameDefault bool     `json:"sameNameDefault"`
		} `json:"sshLogin"`
		Sshd struct {
			Listening bool `json:"listening"`
			HostKeys  bool `json:"hostKeys"`
			Accounts  []struct {
				Username string `json:"username"`
				Exists   bool   `json:"exists"`
			} `json:"accounts"`
			ReportedAt *string `json:"reportedAt"`
		} `json:"sshd"`
	}
	mustJSON(t, r.body, &detail)
	if len(detail.SSHLogin.Accounts) != 1 || detail.SSHLogin.Accounts[0] != "owner" || !detail.SSHLogin.SameNameDefault {
		t.Fatalf("sshLogin %+v", detail.SSHLogin)
	}
	if detail.Sshd.Listening || !detail.Sshd.HostKeys || len(detail.Sshd.Accounts) != 1 || detail.Sshd.Accounts[0].Exists || detail.Sshd.ReportedAt == nil {
		t.Fatalf("sshd %+v", detail.Sshd)
	}

	// Enable Portal-certificate SSH for the owner with account "alice".
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
		p.SSH.AccountMap = []policy.AccountMap{{
			Grantee:  policy.Grantee{Type: "user", ID: f.users["owner"].id.String(), ChainRootKeyID: policy.KeyIDFor(f.users["owner"].pub)},
			Accounts: []string{"alice"},
		}}
	}), http.StatusCreated, "enable portal cert")

	// A certificate is bound to the requesting device key; a MACHINE key gets none (PROTOCOL.md 12.22).
	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{
		"machineId": gpu.String(), "publicKey": pub, "account": "alice",
	}), http.StatusUnprocessableEntity, "device_key_required")
	var machineKey string
	if err := f.st.Pool().QueryRow(t.Context(), `SELECT id::text FROM user_device_keys WHERE user_id = $1 AND kind = 'MACHINE' AND revoked_at IS NULL LIMIT 1`,
		f.users["owner"].id).Scan(&machineKey); err != nil {
		t.Fatalf("the enrolled machine has no MACHINE key: %v", err)
	}
	expectProblem(t, f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{
		"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": machineKey, "account": "alice",
	}), http.StatusForbidden, "machine_key_no_ssh")

	r = f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{
		"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["owner"].dkID.String(), "account": "alice",
	})
	f.expect(r, http.StatusOK, "owner certificate")
	var cert struct {
		Certificate string   `json:"certificate"`
		Principals  []string `json:"principals"`
		KeyID       string   `json:"keyId"`
	}
	mustJSON(t, r.body, &cert)
	if len(cert.Principals) != 1 || cert.Principals[0] != "alice" {
		t.Fatalf("principals %v", cert.Principals)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := parsed.(*ssh.Certificate)
	if !ok || c.CertType != ssh.UserCert {
		t.Fatalf("not a user certificate")
	}
	// One hour, plus the one-minute clock slack that ValidAfter carries (PROTOCOL.md 12.1c, H4).
	if lifetime := c.ValidBefore - c.ValidAfter; lifetime < 3600 || lifetime > 3600+120 {
		t.Fatalf("lifetime %d s, want about 1 h", lifetime)
	}
	if !strings.HasPrefix(cert.KeyID, f.users["owner"].id.String()+":owner:") {
		t.Fatalf("key id %q", cert.KeyID)
	}

	// Administrators hold no implicit SSH.
	r = f.call("POST", "/api/v1/ssh/certificates", "admin", map[string]any{"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["admin"].dkID.String(), "account": "root"})
	expectProblem(t, r, http.StatusForbidden, "ssh_not_granted")

	// The CA public key is served without a token.
	r = f.call("GET", "/api/v1/ssh/ca.pub", "", nil)
	f.expect(r, http.StatusOK, "ca.pub")
	if !strings.HasPrefix(string(r.body), "ssh-ed25519 ") {
		t.Fatalf("ca.pub %q", r.body)
	}
}

func ed25519Key(t *testing.T) (string, []byte, error) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	_ = base64.StdEncoding
	signer, err := ssh.NewSignerFromKey(newEd25519(raw))
	if err != nil {
		return "", nil, err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), raw, nil
}

// Certificate signing is limited per user, far above normal and scripted use (SSHCertificatesPerHour): a loop that
// signs that many succeeds and the next one is 429 rate_limited.
func TestSSHCertificateLimit(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{9}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, authority)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert")
	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() response {
		return f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": f.users["owner"].dkID.String(), "account": "owner"})
	}
	if api.SSHCertificatesPerHour < 600 {
		t.Fatalf("limit %d: normal and scripted use must never reach it", api.SSHCertificatesPerHour)
	}
	for i := range api.SSHCertificatesPerHour {
		if r := sign(); r.status != http.StatusOK {
			t.Fatalf("certificate %d: %d %s", i+1, r.status, r.body)
		}
	}
	expectProblem(t, sign(), http.StatusTooManyRequests, "rate_limited")
}
