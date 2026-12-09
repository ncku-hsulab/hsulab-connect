package api_test

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/sshca"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestTerminalCertificate checks the certificate of a browser terminal key (PROTOCOL.md 12.8): its key ID carries the
// terminal key's sha256 key ID (what hsulabd's revocations name), it ends with the key, and it is restricted to
// loopback with the source-address critical option.
func TestTerminalCertificate(t *testing.T) {
	st := storetest.Open(t)
	authority, err := sshca.Open(t.Context(), st, bytes.Repeat([]byte{7}, 32), true, nil)
	if err != nil {
		t.Fatal(err)
	}
	sf := newSigningFixtureWith(t, authority)
	machine := sf.machine.String()
	sf.expect(sf.uploadPolicy("owner", sf.machine, "owner", func(p *policy.MachinePolicy) {
		p.SSH.Enabled = true
		p.SSH.PortalCert = true
	}), http.StatusCreated, "enable portal cert")

	payload, keyID := sf.terminalDoc(machine, sf.clock())
	env := policy.NewEnvelope(payload, sf.passkey.assert(t, payload, 0, "", ""))
	res := sf.callSID("POST", "/api/v1/terminal-keys", "owner", "sid-owner", map[string]any{"envelope": env})
	sf.expect(res, http.StatusCreated, "register terminal key")
	var reg struct {
		ID        string `json:"id"`
		ExpiresAt string `json:"expiresAt"`
	}
	mustJSON(t, res.body, &reg)

	pub, _, err := ed25519Key(t)
	if err != nil {
		t.Fatal(err)
	}
	r := sf.call("POST", "/api/v1/ssh/certificates", "owner", map[string]any{"machineId": machine, "publicKey": pub, "deviceKeyId": reg.ID, "account": "owner"})
	sf.expect(r, http.StatusOK, "terminal certificate")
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
	if want := sf.users["owner"].id.String() + ":owner:" + keyID; c.KeyId != want || cert.KeyID != want {
		t.Fatalf("certificate key ID %q, want %q", c.KeyId, want)
	}
	if !strings.Contains(c.KeyId, ":sha256:") {
		t.Fatalf("key ID does not name the sha256 terminal key: %q", c.KeyId)
	}
	if got := c.CriticalOptions["source-address"]; got != "127.0.0.1/32,::1/128" {
		t.Fatalf("source-address %q, want loopback", got)
	}
	expires, err := time.Parse(time.RFC3339Nano, reg.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	// The certificate ends at the earlier of one hour and the terminal key's expiry (PROTOCOL.md 12.8, 12.1c).
	if int64(c.ValidBefore) > expires.Unix() {
		t.Fatalf("certificate ends at %d, after the terminal key's expiry %d", c.ValidBefore, expires.Unix())
	}
	if until := time.Until(time.Unix(int64(c.ValidBefore), 0)); until < 55*time.Minute || until > time.Hour+time.Minute {
		t.Fatalf("certificate ends in %s, want about one hour", until)
	}
}
