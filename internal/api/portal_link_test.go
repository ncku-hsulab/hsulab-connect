package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/google/uuid"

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

// listPasskeys makes Portal's directory list exactly these signing Passkeys for the owner.
func (f *fixture) listPasskeys(passkeys ...*testPasskey) {
	f.t.Helper()
	ids := []string{}
	for _, p := range passkeys {
		ids = append(ids, policy.KeyIDFor(p.cose))
	}
	if _, err := f.st.Pool().Exec(f.t.Context(), "UPDATE directory_users SET has_passkey = true, passkey_key_ids = $2 WHERE id = $1", f.users["owner"].id, ids); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) askPasskeyDraft(p *testPasskey) response {
	f.t.Helper()
	return f.call(http.MethodPost, "/api/v1/device-keys/link-draft", "owner", map[string]any{
		"kind": "PASSKEY", "label": "Passkey", "publicKey": policy.EncodeBase64URL(p.cose), "credentialId": policy.EncodeBase64URL(p.credID),
	})
}

// passkeyDraft is the payload that adds p to the owner's chain, for a chain key or Portal to sign.
func (f *fixture) passkeyDraft(p *testPasskey) []byte {
	f.t.Helper()
	r := f.askPasskeyDraft(p)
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

func (f *fixture) postLink(kind, label string, public, credential, payload []byte, sig policy.Signature) response {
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
	payload := f.passkeyDraft(p)
	return f.postLink("PASSKEY", "Passkey", p.cose, p.credID, payload, policy.SignPortalLink(f.portal, payload))
}

// cliLink is the next link of the owner's chain, for a new CLI key.
func (f *portalLinkFixture) cliLink(label string) (cliKey, []byte) {
	f.t.Helper()
	cli := newCLIKey(f.t)
	seq, head := chainHead(f.t, f.fixture, f.users["owner"].id)
	return cli, linkPayload(f.t, &pkUser{id: f.users["owner"].id}, cli, seq, policy.HashBase64URL(head), label)
}

// startWithImplicitRoot replaces the owner's chain with the unsigned Passkey root that a browser sign-in on an empty chain
// stores.
func (f *portalLinkFixture) startWithImplicitRoot(root *testPasskey) {
	f.t.Helper()
	owner := f.users["owner"].id
	implicit, err := policy.PasskeyRootDescriptor(owner.String(), root.credID, root.cose)
	if err != nil {
		f.t.Fatal(err)
	}
	stored, err := implicit.Canonical()
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.Pool().Exec(f.t.Context(), "UPDATE user_device_keys SET kind='PASSKEY', public_key=$2, link_envelope=$3 WHERE user_id=$1", owner, root.cose, stored); err != nil {
		f.t.Fatal(err)
	}
}

// waitingComputer asks for a code for a new CLI key of the owner and returns it with the link to sign.
func (f *portalLinkFixture) waitingComputer() (code string, payload []byte) {
	f.t.Helper()
	r := f.call(http.MethodPost, "/api/v1/device-keys/pending", "owner", map[string]any{
		"publicKey": policy.EncodeBase64URL(newCLIKey(f.t).pub), "noiseKey": policy.EncodeBase64URL(make([]byte, 32)), "label": "laptop",
	})
	f.expect(r, http.StatusCreated, "ask for a code")
	var request struct {
		Code string `json:"code"`
	}
	mustJSON(f.t, r.body, &request)
	r = f.call(http.MethodGet, "/api/v1/device-link-requests/"+request.Code, "owner", nil)
	f.expect(r, http.StatusOK, "read the draft")
	var pending struct {
		Draft struct {
			Payload    string `json:"payload"`
			EmptyChain bool   `json:"emptyChain"`
		} `json:"draft"`
	}
	mustJSON(f.t, r.body, &pending)
	payload, err := policy.DecodeBase64URL(pending.Draft.Payload)
	if err != nil || pending.Draft.EmptyChain {
		f.t.Fatalf("draft %s: %v", r.body, err)
	}
	return request.Code, payload
}

func (f *portalLinkFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.st.Pool().QueryRow(f.t.Context(), query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// TestPortalAddsPasskey follows PROTOCOL.md 12.36: a Passkey that Portal added signs at once, also for a chain whose keys
// are all revoked, and it is recorded like any new signer. A revoked key does not come back this way.
func TestPortalAddsPasskey(t *testing.T) {
	f := newPortalLinkFixture(t)
	owner := f.users["owner"]
	// use has p approve a new computer, which replays the whole stored chain first.
	use := func(p *testPasskey, label string) cliKey {
		t.Helper()
		cli, payload := f.cliLink(label)
		f.expect(f.postLink("CLI", label, cli.pub, nil, payload, p.assert(t, payload, 0, "", "")), http.StatusCreated, "sign with "+label)
		return cli
	}

	first, second := newTestPasskey(t), newTestPasskey(t)
	f.listPasskeys(first, second)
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
	f.expect(f.add(second), http.StatusCreated, "a chain with no live key left")
	use(second, "new laptop")
	expectProblem(t, f.add(first), http.StatusConflict, "device_key_revoked")
}

// Portal vouches for Passkeys and for nothing else, and only with a member key.
func TestPortalLinkRefusals(t *testing.T) {
	f := newPortalLinkFixture(t)
	owner := f.users["owner"].id
	passkey := newTestPasskey(t)
	f.listPasskeys(passkey)
	payload := f.passkeyDraft(passkey)
	_, stranger, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.postLink("PASSKEY", "Passkey", passkey.cose, nil, payload, policy.SignPortalLink(stranger, payload)),
		http.StatusUnprocessableEntity, policy.CodeSignerNotInPreviousSet)
	expectProblem(t, f.postLink("CLI", "Passkey", passkey.cose, nil, payload, policy.SignPortalLink(f.portal, payload)),
		http.StatusUnprocessableEntity, "device_key_kind")
	cli, link := f.cliLink("thief")
	expectProblem(t, f.postLink("CLI", "thief", cli.pub, nil, link, policy.SignPortalLink(f.portal, link)),
		http.StatusUnprocessableEntity, policy.CodePortalLinkInvalid)

	if n := f.count("SELECT count(*) FROM user_device_keys WHERE user_id=$1", owner); n != 1 {
		t.Fatalf("%d keys, a refused link was stored", n)
	}
	// The table agrees: only a Passkey may lack a signer.
	exec := func(query string, args ...any) error {
		_, err := f.st.Pool().Exec(t.Context(), query, args...)
		return err
	}
	insert := "INSERT INTO user_device_keys(id,user_id,kind,public_key,label,chain_seq,link_envelope,signature,chain_generation) VALUES ($1,$2,$3,'k','k',1,'{}','s',1)"
	if exec(insert, uuid.New(), owner, "CLI") == nil || exec(insert, uuid.New(), owner, "PASSKEY") != nil {
		t.Fatal("the signer constraint is wrong")
	}
}

// A signature has no end date, a registration has. A link that was signed before the member removed its Passkey in Portal
// adds nothing, whoever signed it, and no draft is made for such a Passkey.
func TestRemovedPasskeyJoinsNoChain(t *testing.T) {
	f := newPortalLinkFixture(t)
	owner := f.users["owner"]
	passkey := newTestPasskey(t)
	f.listPasskeys(passkey)
	payload := f.passkeyDraft(passkey)
	byOwner, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(owner.pub), Type: policy.KeyTypeEd25519, Public: owner.pub}, owner.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	f.listPasskeys()
	for _, sig := range []policy.Signature{policy.SignPortalLink(f.portal, payload), byOwner} {
		expectProblem(t, f.postLink("PASSKEY", "Passkey", passkey.cose, passkey.credID, payload, sig), http.StatusUnprocessableEntity, "passkey_not_registered")
	}
	expectProblem(t, f.askPasskeyDraft(passkey), http.StatusUnprocessableEntity, "passkey_not_registered")
	f.listPasskeys(passkey)
	f.expect(f.postLink("PASSKEY", "Passkey", passkey.cose, passkey.credID, payload, byOwner), http.StatusCreated, "the same link once Portal lists the Passkey")
}

// The head after an implicit root is empty, so a draft that hashes the stored root fits no signature. Portal and the root
// Passkey can both sign the first link, for a Passkey and for a computer that waits for approval.
func TestFirstLinkAfterImplicitRoot(t *testing.T) {
	start := func(t *testing.T) (f *portalLinkFixture, root, added *testPasskey) {
		t.Helper()
		f, root, added = newPortalLinkFixture(t), newTestPasskey(t), newTestPasskey(t)
		f.startWithImplicitRoot(root)
		f.listPasskeys(root, added)
		return f, root, added
	}
	// approve has p sign a later link, which replays the stored chain.
	approve := func(f *portalLinkFixture, p *testPasskey) response {
		f.t.Helper()
		cli, payload := f.cliLink("laptop")
		return f.postLink("CLI", "laptop", cli.pub, nil, payload, p.assert(f.t, payload, 0, "", ""))
	}
	t.Run("Portal", func(t *testing.T) {
		f, root, added := start(t)
		f.expect(f.add(added), http.StatusCreated, "Portal adds a Passkey")
		f.expect(approve(f, added), http.StatusCreated, "the new Passkey signs")
		f.expect(approve(f, root), http.StatusCreated, "the root signs")
	})
	t.Run("root Passkey", func(t *testing.T) {
		f, root, added := start(t)
		payload := f.passkeyDraft(added)
		f.expect(f.postLink("PASSKEY", "Passkey", added.cose, added.credID, payload, root.assert(t, payload, 0, "", "")), http.StatusCreated, "the root adds a Passkey")
		f.expect(approve(f, added), http.StatusCreated, "the new Passkey signs")
	})
	t.Run("revoked root", func(t *testing.T) {
		f, root, added := start(t)
		revokeUnsigned(t, f.st, f.users["owner"].id, policy.KeyIDFor(root.cose), "directory")
		payload := f.passkeyDraft(added)
		expectProblem(t, f.postLink("PASSKEY", "Passkey", added.cose, added.credID, payload, root.assert(t, payload, 0, "", "")),
			http.StatusUnprocessableEntity, "signer_not_in_chain")
		f.expect(f.add(added), http.StatusCreated, "Portal adds a Passkey")
		f.expect(approve(f, added), http.StatusCreated, "the new Passkey signs")
		if r := approve(f, root); r.status != http.StatusUnprocessableEntity {
			t.Fatalf("the revoked root signed: %d %s", r.status, r.body)
		}
	})
	t.Run("computer waiting for approval", func(t *testing.T) {
		f, root, _ := start(t)
		code, payload := f.waitingComputer()
		var draft policy.DeviceLink
		mustJSON(t, payload, &draft)
		if draft.PrevHash != "" || draft.ChainSeq != 1 {
			t.Fatalf("draft %+v", draft)
		}
		r := f.call(http.MethodPost, "/api/v1/device-keys/pending/"+code+"/link", "owner", map[string]any{
			"link": policy.NewEnvelope(payload, root.assert(t, payload, 0, "", "")),
		})
		f.expect(r, http.StatusCreated, "the root approves the computer")
	})
}
