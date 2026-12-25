package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// portalLinkFixture is a server that trusts one Portal member key.
type portalLinkFixture struct {
	*fixture
	portal ed25519.PrivateKey
}

func newPortalLinkFixture(t *testing.T) *portalLinkFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	memberKey := func(id string) (ed25519.PublicKey, bool) { return public, id == policy.KeyIDFor(public) }
	return &portalLinkFixture{newFixtureDeps(t, api.Deps{Store: storetest.Open(t), MemberKey: memberKey}, nil), private}
}

// draft is the payload the dashboard asks Connect for and has Portal sign.
func (f *portalLinkFixture) draft(p *testPasskey) []byte {
	f.t.Helper()
	r := f.call(http.MethodPost, "/api/v1/device-keys/link-draft", "owner", map[string]any{
		"kind": "PASSKEY", "label": "Passkey", "publicKey": policy.EncodeBase64URL(p.cose), "credentialId": policy.EncodeBase64URL(p.credID),
	})
	f.expect(r, http.StatusOK, "link draft")
	var out struct {
		Payload string `json:"payload"`
	}
	mustJSON(f.t, r.body, &out)
	raw, err := policy.DecodeBase64URL(out.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *portalLinkFixture) post(kind, label string, public, credential, payload []byte, sig policy.Signature) response {
	f.t.Helper()
	body := map[string]any{"kind": kind, "label": label, "publicKey": policy.EncodeBase64URL(public), "link": policy.NewEnvelope(payload, sig)}
	if credential != nil {
		body["credentialId"] = policy.EncodeBase64URL(credential)
	}
	return f.call(http.MethodPost, "/api/v1/device-keys", "owner", body)
}

// add has Portal add p to the owner's chain.
func (f *portalLinkFixture) add(p *testPasskey) response {
	f.t.Helper()
	payload := f.draft(p)
	return f.post("PASSKEY", "Passkey", p.cose, p.credID, payload, policy.SignPortalLink(f.portal, payload))
}

// cliLink is the next link of the owner's chain, for a new CLI key.
func (f *portalLinkFixture) cliLink(label string) (cliKey, []byte) {
	f.t.Helper()
	cli := newCLIKey(f.t)
	seq, head := chainHead(f.t, f.fixture, f.users["owner"].id)
	return cli, linkPayload(f.t, &pkUser{id: f.users["owner"].id}, cli, seq, policy.HashBase64URL(head), label)
}

func (f *portalLinkFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.st.Pool().QueryRow(f.t.Context(), query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// TestPortalAddsPasskey follows PROTOCOL.md 12.35: a Passkey that Portal added signs at once, also for a chain whose keys
// are all revoked, and it is recorded like any new signer. A revoked key does not come back this way.
func TestPortalAddsPasskey(t *testing.T) {
	f := newPortalLinkFixture(t)
	owner := f.users["owner"]
	// use has p approve a new computer, which replays the whole stored chain first.
	use := func(p *testPasskey, label string) cliKey {
		t.Helper()
		cli, payload := f.cliLink(label)
		f.expect(f.post("CLI", label, cli.pub, nil, payload, p.assert(t, payload, 0, "", "")), http.StatusCreated, "sign with "+label)
		return cli
	}

	first := newTestPasskey(t)
	created := f.add(first)
	f.expect(created, http.StatusCreated, "Portal adds a Passkey")
	var key listedKey
	mustJSON(t, created.body, &key)
	if key.Kind != "PASSKEY" || key.ChainSeq != 1 || key.SignedBy != nil {
		t.Fatalf("stored %+v, want a Passkey that no chain key signed", key)
	}
	if f.count("SELECT count(*) FROM feed_items WHERE kind='user_chain' AND payload->>'keyId'=$1", policy.KeyIDFor(first.cose)) != 1 ||
		f.count("SELECT count(*) FROM audit_events WHERE action='device_key.added' AND actor_user_id=$1", owner.id) != 1 {
		t.Fatal("a new signer must be fed and audited")
	}
	phone := use(first, "phone")

	for _, id := range []string{policy.KeyIDFor(owner.pub), policy.KeyIDFor(first.cose), policy.KeyIDFor(phone.pub)} {
		revokeUnsigned(t, f.st, owner.id, id, "directory")
	}
	second := newTestPasskey(t)
	f.expect(f.add(second), http.StatusCreated, "a chain with no live key left")
	use(second, "new laptop")
	expectProblem(t, f.add(first), http.StatusConflict, "device_key_revoked")
}

// Portal vouches for Passkeys and for nothing else, and only with a member key.
func TestPortalLinkRefusals(t *testing.T) {
	f := newPortalLinkFixture(t)
	owner := f.users["owner"].id
	passkey := newTestPasskey(t)
	payload := f.draft(passkey)
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.post("PASSKEY", "Passkey", passkey.cose, nil, payload, policy.SignPortalLink(stranger, payload)),
		http.StatusUnprocessableEntity, policy.CodeSignerNotInPreviousSet)
	expectProblem(t, f.post("CLI", "Passkey", passkey.cose, nil, payload, policy.SignPortalLink(f.portal, payload)),
		http.StatusUnprocessableEntity, "device_key_kind")
	cli, link := f.cliLink("thief")
	expectProblem(t, f.post("CLI", "thief", cli.pub, nil, link, policy.SignPortalLink(f.portal, link)),
		http.StatusUnprocessableEntity, policy.CodePortalLinkInvalid)

	// An implicit root is not signed yet, so nothing binds Portal's link to it. The root Passkey approves instead.
	root := newTestPasskey(t)
	implicit, err := policy.PasskeyRootDescriptor(owner.String(), root.credID, root.cose)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := implicit.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) error {
		_, err := f.st.Pool().Exec(t.Context(), query, args...)
		return err
	}
	if err := exec("UPDATE user_device_keys SET kind='PASSKEY', public_key=$2, link_envelope=$3 WHERE user_id=$1", owner, root.cose, stored); err != nil {
		t.Fatal(err)
	}
	next, err := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: owner.String(), ChainSeq: 1, Label: "Passkey",
		NewKey: policy.SignerRef{KeyID: policy.KeyIDFor(passkey.cose), Type: policy.KeyTypeWebAuthn, PublicKey: policy.EncodeBase64URL(passkey.cose), Label: "Passkey"},
	})
	if err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.post("PASSKEY", "Passkey", passkey.cose, nil, next, policy.SignPortalLink(f.portal, next)),
		http.StatusUnprocessableEntity, policy.CodePortalLinkInvalid)

	if n := f.count("SELECT count(*) FROM user_device_keys WHERE user_id=$1", owner); n != 1 {
		t.Fatalf("%d keys, a refused link was stored", n)
	}
	// The table agrees: only a Passkey may lack a signer.
	insert := "INSERT INTO user_device_keys(id,user_id,kind,public_key,label,chain_seq,link_envelope,signature,chain_generation) VALUES ($1,$2,$3,'k','k',1,'{}','s',1)"
	if exec(insert, uuid.New(), owner, "CLI") == nil || exec(insert, uuid.New(), owner, "PASSKEY") != nil {
		t.Fatal("the signer constraint is wrong")
	}
}
