package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestDeviceKeyCertificateNamesSHA256KeyID checks that a device-key certificate's key ID carries the device key's
// sha256 key ID (policy.KeyIDFor of its public key), the form revocations and hsulabd name, not the row UUID.
func TestDeviceKeyCertificateNamesSHA256KeyID(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{5}, 32), true, nil)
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
	owner := f.users["owner"]
	r := f.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{
		"machineId": gpu.String(), "publicKey": pub, "deviceKeyId": owner.dkID.String(), "account": "owner",
	})
	f.expect(r, http.StatusOK, "device-key certificate")
	var cert struct {
		Certificate string `json:"certificate"`
		KeyID       string `json:"keyId"`
	}
	mustJSON(t, r.body, &cert)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := parsed.(*ssh.Certificate)
	if !ok {
		t.Fatal("not a certificate")
	}
	want := owner.id.String() + ":owner:" + policy.KeyIDFor(owner.pub)
	if c.KeyId != want || cert.KeyID != want {
		t.Fatalf("certificate key ID %q, want %q", c.KeyId, want)
	}
	if c.KeyId == owner.id.String()+":owner:"+owner.dkID.String() {
		t.Fatal("device part is the row UUID, not the sha256 key ID")
	}
}
