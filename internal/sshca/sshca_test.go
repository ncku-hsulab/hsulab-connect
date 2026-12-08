package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSignCapsValidityAndAddsSourceAddress checks the terminal-key options: the certificate ends at the earlier of the
// default lifetime and ValidUntil, and SourceAddress becomes the source-address critical option.
func TestSignCapsValidityAndAddsSourceAddress(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	a := &Authority{signer: signer, now: func() time.Time { return now }}
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	parse := func(res Result) *ssh.Certificate {
		t.Helper()
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		return key.(*ssh.Certificate)
	}

	plain, err := a.Sign(t.Context(), Request{PublicKey: line, KeyID: "u:g:none", Principals: []string{"alice"}})
	if err != nil {
		t.Fatal(err)
	}
	if c := parse(plain); c.ValidBefore != uint64(now.Add(CertLifetime).Unix()) || len(c.CriticalOptions) != 0 {
		t.Fatalf("default certificate: valid before %d, critical %v", c.ValidBefore, c.CriticalOptions)
	}

	short := now.Add(20 * time.Minute)
	res, err := a.Sign(t.Context(), Request{
		PublicKey: line, KeyID: "u:g:sha256:x", Principals: []string{"alice"},
		ValidUntil: short, SourceAddress: "127.0.0.1/32,::1/128",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := parse(res)
	if c.ValidBefore != uint64(short.Unix()) || !res.ValidBefore.Equal(short) {
		t.Fatalf("capped certificate ends at %d, want %d", c.ValidBefore, short.Unix())
	}
	if c.CriticalOptions["source-address"] != "127.0.0.1/32,::1/128" {
		t.Fatalf("critical options %v", c.CriticalOptions)
	}

	// A ValidUntil beyond the default does not extend the lifetime.
	long, err := a.Sign(t.Context(), Request{PublicKey: line, KeyID: "u:g:none", Principals: []string{"alice"}, ValidUntil: now.Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if parse(long).ValidBefore != uint64(now.Add(CertLifetime).Unix()) {
		t.Fatal("ValidUntil extended the lifetime")
	}
	if _, err := a.Sign(t.Context(), Request{PublicKey: line, KeyID: "u:g:x", Principals: []string{"alice"}, ValidUntil: now.Add(-time.Second)}); err == nil {
		t.Fatal("an expired key was certified")
	}
}
