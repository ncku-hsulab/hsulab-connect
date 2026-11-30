package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func testKey(t *testing.T, seedByte byte) (ed25519.PrivateKey, PinnedKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte
	}
	priv := ed25519.NewKeyFromSeed(seed)
	key, err := NewEd25519Key(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return priv, key
}

func TestTimestampFormat(t *testing.T) {
	ts := NewTimestamp(time.Date(2026, 11, 29, 10, 0, 0, 500_000_000, time.UTC))
	out, err := json.Marshal(ts)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `"2026-11-29T10:00:00Z"` {
		t.Fatalf("marshal = %s", out)
	}
	for _, bad := range []string{`"2026-11-29T10:00:00.000Z"`, `"2026-11-29T10:00:00+00:00"`, `"2026-11-29"`, `"2026-11-29T10:00:00"`} {
		var got Timestamp
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	var zero Timestamp
	if _, err := json.Marshal(zero); err == nil {
		t.Error("marshaled a zero timestamp")
	}
	sub := Timestamp{Time: time.Date(2026, 1, 1, 0, 0, 0, 1, time.UTC)}
	if _, err := json.Marshal(sub); err == nil {
		t.Error("marshaled a sub-second timestamp")
	}
}

func TestClockSkewFailsClosed(t *testing.T) {
	relay := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	if err := CheckClockSkew(relay.Add(MaxClockSkew), relay); err != nil {
		t.Errorf("exactly at tolerance rejected: %v", err)
	}
	if CodeOf(CheckClockSkew(relay.Add(MaxClockSkew+time.Second), relay)) != CodeClockSkew {
		t.Error("ahead beyond tolerance accepted")
	}
	if CodeOf(CheckClockSkew(relay.Add(-MaxClockSkew-time.Second), relay)) != CodeClockSkew {
		t.Error("behind beyond tolerance accepted")
	}
}

func TestGrantActive(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	if !GrantActive(nil, now) {
		t.Error("permanent grant inactive")
	}
	future := NewTimestamp(now.Add(time.Hour))
	past := NewTimestamp(now.Add(-time.Second))
	if !GrantActive(&future, now) {
		t.Error("grant before expiry inactive")
	}
	if GrantActive(&past, now) {
		t.Error("expired grant active")
	}
	if GrantActive(&future, now.Add(2*time.Hour)) {
		t.Error("grant active after expiry")
	}
}

func TestWithRevocationDoesNotMutateEarlierState(t *testing.T) {
	_, key := testKey(t, 1)
	before := NewMachineState("7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10", key.ID, []SignerChain{{UserID: "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60", RootKeyID: key.ID}})
	after := before.WithRevocation("11111111-2222-4333-8444-555555555501")
	if len(before.Revoked) != 0 {
		t.Fatal("earlier state was mutated")
	}
	if _, ok := after.Revoked["11111111-2222-4333-8444-555555555501"]; !ok {
		t.Fatal("revocation not recorded")
	}
}

func TestPinnedKeyFromRefRejectsMismatchedID(t *testing.T) {
	_, key := testKey(t, 2)
	ref := key.Ref("x")
	ref.KeyID = "sha256:" + strings.Repeat("0", 64)
	if _, err := PinnedKeyFromRef(ref); CodeOf(err) != CodeKeyInvalid {
		t.Fatalf("mismatched keyId accepted: %v", err)
	}
	ref = key.Ref("x")
	ref.Type = "rsa"
	if _, err := PinnedKeyFromRef(ref); CodeOf(err) != CodeKeyInvalid {
		t.Fatalf("unknown key type accepted: %v", err)
	}
}

func TestBase64URLIsStrict(t *testing.T) {
	if _, err := DecodeBase64URL("AAAA="); err == nil {
		t.Error("padded base64url accepted")
	}
	if _, err := DecodeBase64URL("AB+/"); err == nil {
		t.Error("standard base64 alphabet accepted")
	}
	if _, err := DecodeBase64URL("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err != nil {
		t.Errorf("valid base64url rejected: %v", err)
	}
}

func TestVerifyEnvelopeRejectsSignatureShapes(t *testing.T) {
	priv, key := testKey(t, 3)
	payload := []byte(`{"a":1}`)
	good, err := SignEd25519(key, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	v := Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}
	signers := []PinnedKey{key}

	if _, err := v.VerifyEnvelope(NewEnvelope(payload, good), signers); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if CodeOf(errOf(v.VerifyEnvelope(NewEnvelope(payload), signers))) != CodeNoSignature {
		t.Error("no signatures accepted")
	}
	if CodeOf(errOf(v.VerifyEnvelope(NewEnvelope(payload, good, good), signers))) != CodeDuplicateSignature {
		t.Error("duplicate signature accepted")
	}
	if CodeOf(errOf(v.VerifyEnvelope(NewEnvelope([]byte(`{ "a": 1 }`), good), signers))) != CodePayloadNotCanonical {
		t.Error("non-canonical payload accepted")
	}
	wrongType := good
	wrongType.Type = KeyTypeWebAuthn
	if CodeOf(errOf(v.VerifyEnvelope(NewEnvelope(payload, wrongType), signers))) != CodeSignatureTypeMismatch {
		t.Error("signature type mismatch accepted")
	}
	if CodeOf(errOf(v.VerifyEnvelope(Envelope{Payload: "!!", Signatures: []Signature{good}}, signers))) != CodePayloadEncoding {
		t.Error("bad payload encoding accepted")
	}
}

func TestDecodeEnvelopeRejectsUnknownFields(t *testing.T) {
	if _, err := DecodeEnvelope([]byte(`{"payload":"AA","signatures":[],"extra":1}`)); err == nil {
		t.Error("unknown envelope field accepted")
	}
}

func TestWebAuthnCOSEValidation(t *testing.T) {
	// RS256 (alg -257) is not an accepted passkey algorithm.
	rsa, err := cbor.Marshal(map[int]any{1: 3, 3: -257, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewWebAuthnKey(rsa); CodeOf(err) != CodeKeyInvalid {
		t.Errorf("RS256 COSE key accepted: %v", err)
	}
	if _, err := NewWebAuthnKey([]byte{0xff}); err == nil {
		t.Error("garbage COSE key accepted")
	}
}

func TestNewEd25519KeyLength(t *testing.T) {
	if _, err := NewEd25519Key(make([]byte, 31)); CodeOf(err) != CodeKeyInvalid {
		t.Error("31-byte ed25519 key accepted")
	}
}

func TestAcceptPolicyNeverTrustsUnverifiedVersion(t *testing.T) {
	// A version that verifies nothing must not change the head, even when the rest looks right.
	priv, key := testKey(t, 4)
	_ = priv
	state := NewMachineState("7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10", key.ID, []SignerChain{{UserID: "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60", RootKeyID: key.ID}})
	doc := []byte(`{"type":"hsulab.machine-policy/1"}`)
	env := NewEnvelope(doc)
	if _, _, err := state.AcceptPolicy(env, Verifier{RPID: "x"}, time.Now()); err == nil {
		t.Fatal("unsigned document accepted")
	}
	if state.Version != 0 || state.HeadHash != "" {
		t.Fatal("state changed on rejection")
	}
}

func errOf[T any](_ T, err error) error { return err }
