package api_test

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
)

// retirePasskey makes Portal's directory say that the user removed p, the root of their chain.
func (f *fixture) retirePasskey(user uuid.UUID, p *testPasskey) {
	f.t.Helper()
	id := policy.KeyIDFor(p.cose)
	if _, err := f.st.Pool().Exec(f.t.Context(), "UPDATE directory_users SET passkey_key_ids = $2, retired_root_key_id = $3 WHERE id = $1", user, []string{id}, id); err != nil {
		f.t.Fatal(err)
	}
}

// signedBy signs doc with p and attaches the proof of links.
func signedBy(t *testing.T, p *testPasskey, doc any, links []policy.Envelope) policy.Envelope {
	t.Helper()
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, p.assert(t, payload, 0, "", ""))
	env.Chains = []policy.ChainProof{{Links: links}}
	return env
}

// meshRules is the next version of a machine's connection rules as name drafts it, signed with p.
func (f *fixture) meshRules(machine uuid.UUID, name string, p *testPasskey) (env policy.Envelope, signerRevoked bool) {
	f.t.Helper()
	r := f.call(http.MethodGet, "/api/v1/machines/"+machine.String()+"/policy/draft?format=mesh", name, nil)
	f.expect(r, http.StatusOK, "mesh draft")
	var d struct {
		Payload       string              `json:"payload"`
		Chains        []policy.ChainProof `json:"chains"`
		SignerRevoked bool                `json:"signerRevoked"`
	}
	mustJSON(f.t, r.body, &d)
	raw, err := policy.DecodeBase64URL(d.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	var doc docs.Policy
	mustJSON(f.t, raw, &doc)
	prepareMeshDraft(f.t, &doc)
	commitment, payload := meshSigningInput(f.t, doc)
	input, err := jcs.Marshal(commitment)
	if err != nil {
		f.t.Fatal(err)
	}
	env = policy.NewEnvelope(payload, p.assert(f.t, input, 0, "", ""))
	env.Chains = d.Chains
	return env, d.SignerRevoked
}

// signedRequests are the requests by which the owner stores a new document that sf.passkey signed, itself or through a
// browser key. All of them are good while the Passkey is registered and the owner is signed in.
var signedRequests = map[string]func(t *testing.T, sf *signingFixture) (path string, body any){
	"machine policy": func(t *testing.T, sf *signingFixture) (string, any) {
		return sf.machinePath() + "/policy", signedBy(t, sf.passkey, json.RawMessage(sf.draftPayload(nil)), sf.links)
	},
	"machine policy by a browser key": func(_ *testing.T, sf *signingFixture) (string, any) {
		sk := newSessionKey(sf.t)
		_, del := sf.register(sk, "sid-owner", "Safari", time.Hour)
		return sf.machinePath() + "/policy", sf.sessionPolicy(sk, del, nil)
	},
	"connection rules": func(_ *testing.T, sf *signingFixture) (string, any) {
		env, _ := sf.meshRules(sf.machine, "owner", sf.passkey)
		return sf.machinePath() + "/policy", env
	},
	"browser key": func(t *testing.T, sf *signingFixture) (string, any) {
		return "/api/v1/session-keys", map[string]any{
			"delegation": delegation(t, sf.passkey, newSessionKey(t), "Safari", sf.clock(), sf.clock().Add(time.Hour)),
		}
	},
	"device link": func(t *testing.T, sf *signingFixture) (string, any) {
		cli := newCLIKey(t)
		seq, head := chainHead(t, sf.fixture, sf.users["owner"].id)
		payload := linkPayload(t, &pkUser{id: sf.users["owner"].id}, cli, seq, policy.HashBase64URL(head), "phone")
		return "/api/v1/device-keys", map[string]any{
			"kind": "CLI", "label": "phone", "publicKey": policy.EncodeBase64URL(cli.pub),
			"link": policy.NewEnvelope(payload, sf.passkey.assert(t, payload, 0, "", "")),
		}
	},
	"revocation": func(t *testing.T, sf *signingFixture) (string, any) {
		owner := sf.users["owner"]
		seq, head := chainHead(t, sf.fixture, owner.id)
		phone, _, _, _ := linkDevice(t, sf.fixture, owner, owner.pub, owner.priv, seq, head, "phone")
		path := "/api/v1/device-keys/" + phone.String()
		preview := sf.call(http.MethodGet, path+"/revoke-preview", "owner", nil)
		sf.expect(preview, http.StatusOK, "preview")
		return path + "/revoke", revocationRequest(t, preview.body, nil, func(payload []byte) policy.Signature {
			return sf.passkey.assert(t, payload, 0, "", "")
		})
	},
	"account removal": func(t *testing.T, sf *signingFixture) (string, any) {
		return sf.machinePath() + "/account-removals", signedBy(t, sf.passkey, policy.AccountRemoval{
			Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: sf.machine.String(),
			Accounts: []policy.AccountRemoved{{Username: "alice"}}, IssuedAt: policy.NewTimestamp(time.Now()),
		}, sf.links)
	},
	"signing request": func(t *testing.T, sf *signingFixture) (string, any) {
		payload := sf.draftPayload(nil)
		id := sf.createRequest("sid-lab-pc", payload)
		return "/api/v1/signing-requests/" + id + "/signature", map[string]any{
			"signature": sf.passkey.assert(t, payload, 0, "", ""), "chains": []policy.ChainProof{{Links: sf.links}},
		}
	},
	"acceptance of a machine": func(t *testing.T, sf *signingFixture) (string, any) {
		offered := sf.enrollMachine("grantee", "offered", "PERSONAL")
		r := sf.call(http.MethodPost, changeBase(offered), "grantee", map[string]any{
			"target": map[string]any{"type": "user", "userId": sf.users["owner"].id.String()}, "previousOwner": "remove",
		})
		sf.expect(r, http.StatusCreated, "offer")
		change := asMap(t, r)
		doc, err := policy.DecodeBase64URL(sf.acceptanceFor("owner", change, offered).Payload)
		if err != nil {
			t.Fatal(err)
		}
		return changeBase(offered) + "/" + change["id"].(string) + "/accept", signedBy(t, sf.passkey, json.RawMessage(doc), sf.links)
	},
}

func (sf *signingFixture) machinePath() string { return "/api/v1/machines/" + sf.machine.String() }

// TestRemovedPasskeySignsNothingNew (PROTOCOL.md 12.35, rule 5): from the moment Portal no longer lists a Passkey as
// registered, no route takes a document it signs, itself or through a browser key. The same request is good while the
// Passkey is registered. TestSlowBodyStoresNoKey covers the routes that add a key.
func TestRemovedPasskeySignsNothingNew(t *testing.T) {
	for name, route := range signedRequests {
		t.Run(name, func(t *testing.T) {
			sf := newSigningFixture(t)
			path, body := route(t, sf)
			send := func() response { return sf.callSID(http.MethodPost, path, "owner", "sid-owner", body) }
			sf.listPasskeys()
			expectProblem(t, send(), http.StatusUnprocessableEntity, "passkey_not_registered")
			sf.retirePasskey(sf.users["owner"].id, sf.passkey)
			expectProblem(t, send(), http.StatusUnprocessableEntity, "passkey_not_registered")
			if _, err := sf.st.Pool().Exec(t.Context(), "UPDATE directory_users SET retired_root_key_id = NULL"); err != nil {
				t.Fatal(err)
			}
			if r := send(); r.status >= http.StatusMultipleChoices {
				t.Fatalf("the same request by a registered Passkey: %d %s", r.status, r.body)
			}
		})
	}
}

// TestMemberGoneFromTheDirectoryHasNoPasskey: Portal registers no Passkey of a member who leaves the directory while the
// request is on its way. That is a refusal, not a server error.
func TestMemberGoneFromTheDirectoryHasNoPasskey(t *testing.T) {
	sf := newSigningFixture(t)
	r := sf.callSlowly("owner", "/api/v1/device-keys/link-draft", map[string]any{
		"kind": "PASSKEY", "label": "Passkey", "publicKey": policy.EncodeBase64URL(sf.passkey.cose), "credentialId": policy.EncodeBase64URL(sf.passkey.credID),
	}, func() { sf.exec("DELETE FROM directory_users WHERE id = $1", sf.users["owner"].id) })
	expectProblem(t, r, http.StatusUnprocessableEntity, "passkey_not_registered")
}

// TestEveryDelegationMustSignNow: the verifier may take any delegation of an envelope, so one by a registered Passkey does
// not cover for one by a removed Passkey.
func TestEveryDelegationMustSignNow(t *testing.T) {
	sf := newSigningFixture(t)
	other := newTestPasskey(t)
	sf.listPasskeys(sf.passkey, other)
	link := sf.passkeyDraft(other)
	sf.expect(sf.postLink("PASSKEY", "Passkey", other.cose, other.credID, link, sf.passkey.assert(t, link, 0, "", "")), http.StatusCreated, "second Passkey")
	sf.links = sf.ownerChain()

	sk := newSessionKey(t)
	_, del := sf.register(sk, "sid-owner", "Safari", time.Hour)
	env := sf.sessionPolicy(sk, del, nil)
	good := delegation(t, other, sk, "Safari", sf.clock(), sf.clock().Add(time.Hour))
	env.Chains = append([]policy.ChainProof{{Links: sf.links, Delegation: &good}}, env.Chains...)

	sf.listPasskeys(other)
	expectProblem(t, sf.upload("sid-owner", env), http.StatusUnprocessableEntity, "passkey_not_registered")
	sf.listPasskeys(sf.passkey, other)
	sf.expect(sf.upload("sid-owner", env), http.StatusCreated, "both Passkeys registered")
}

// TestRulesOfARemovedPasskeyStand (PROTOCOL.md 12.35, rules 5 and 7): the rules it signed before keep the owner's machines
// connected, and the draft asks for a new signature, which the machine's shared connections need.
func TestRulesOfARemovedPasskeyStand(t *testing.T) {
	sf := newSigningFixture(t)
	owner := sf.users["owner"].id
	env, _ := sf.meshRules(sf.machine, "owner", sf.passkey)
	sf.expect(sf.call(http.MethodPost, sf.machinePath()+"/policy", "owner", env), http.StatusCreated, "rules")
	signer := func() (stands, signAgain bool) {
		rows, err := sf.st.Queries().ListDeviceKeysForUser(t.Context(), owner)
		if err != nil {
			t.Fatal(err)
		}
		_, stands = devicechain.LiveSignerOf(rows, env)
		_, signAgain = sf.meshRules(sf.machine, "owner", sf.passkey)
		return stands, signAgain
	}
	if stands, signAgain := signer(); !stands || signAgain {
		t.Fatalf("a registered Passkey: stands %v, sign again %v", stands, signAgain)
	}
	sf.listPasskeys()
	if stands, signAgain := signer(); !stands || !signAgain {
		t.Fatalf("a removed Passkey: stands %v, sign again %v", stands, signAgain)
	}
	sf.retirePasskey(owner, sf.passkey)
	if stands, signAgain := signer(); !stands || !signAgain {
		t.Fatalf("a removed chain root: stands %v, sign again %v", stands, signAgain)
	}
	revokeUnsigned(t, sf.st, owner, policy.KeyIDFor(sf.passkey.cose), "directory")
	if stands, signAgain := signer(); stands || !signAgain {
		t.Fatalf("a revoked Passkey: stands %v, sign again %v", stands, signAgain)
	}
}

// TestAdministratorSignsRevocation: a live administrator revokes a member's key with their Passkey. Once they removed that
// Passkey in Portal, it signs no revocation, lab rules or machine group, although its chain still names an administrator.
func TestAdministratorSignsRevocation(t *testing.T) {
	f, _, phoneID, preview, _ := phoneRevocation(t)
	lab := f.enrollMachine("admin", "lab-gpu", "LAB")
	admin, root := addMeshSigner(t, f, "revoking-admin", true)
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = true WHERE id = $1", admin.id); err != nil {
		t.Fatal(err)
	}
	body := revocationRequest(t, preview, nil, func(payload []byte) policy.Signature { return admin.passkey.assert(t, payload, 0, "", "") })
	for i, raw := range body["documents"].([]json.RawMessage) {
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		env.Chains = append(env.Chains, policy.ChainProof{Links: []policy.Envelope{root}})
		if body["documents"].([]json.RawMessage)[i], err = env.Canonical(); err != nil {
			t.Fatal(err)
		}
	}
	revoke := func() response {
		return f.call(http.MethodPost, "/api/v1/device-keys/"+phoneID+"/revoke", "owner", body)
	}

	f.retirePasskey(admin.id, admin.passkey)
	expectProblem(t, revoke(), http.StatusUnprocessableEntity, "passkey_not_registered")
	rules, _ := f.meshRules(lab, admin.name, admin.passkey)
	expectProblem(t, f.call(http.MethodPost, "/api/v1/machines/"+lab.String()+"/policy", admin.name, rules), http.StatusUnprocessableEntity, "passkey_not_registered")
	group := docs.Group{Type: docs.GroupType, GroupID: uuid.NewString(), Name: "GPU", Version: 1, Members: []string{lab.String()}, Signers: []string{policy.KeyIDFor(admin.passkey.cose)}}
	salts, err := docs.NewGroupSalts(group)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := docs.GroupCommitmentFor(group, salts)
	if err != nil {
		t.Fatal(err)
	}
	expectProblem(t, f.call(http.MethodPost, "/api/v1/mesh-groups", admin.name, meshsigner.GroupDocument{
		Group: group, Salts: salts, Envelope: signedBy(t, admin.passkey, commitment, []policy.Envelope{root}),
	}), http.StatusUnprocessableEntity, "passkey_not_registered")

	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET retired_root_key_id = NULL"); err != nil {
		t.Fatal(err)
	}
	f.expect(revoke(), http.StatusOK, "a live administrator's Passkey")
}

// TestUploaderSignsTheirRules: a member uploads only what they signed, so a grant names one member and that member's
// revocation finds it. Two administrators may sign the same lab machine.
func TestUploaderSignsTheirRules(t *testing.T) {
	f := newFixture(t)
	lab, machineKey := f.enrollMachineKey("admin", "lab-gpu", "LAB")
	second, _ := addMeshSigner(t, f, "second-admin", true)
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET admin = true WHERE id = $1", second.id); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/machines/" + lab.String() + "/policy"
	version, head, doc := f.draftOf("admin", lab)
	doc.Version, doc.PrevHash, doc.IssuedAt = uint64(version), head, policy.NewTimestamp(time.Now())
	doc.Grants = append(doc.Grants, grantDoc(f.users["grantee"].id.String(), "user", policy.KeyIDFor(f.users["grantee"].pub)))
	env := f.signEd(f.users["admin"], doc)
	expectProblem(t, f.call(http.MethodPost, path, second.name, env), http.StatusForbidden, "not_a_signer")
	f.expect(f.call(http.MethodPost, path, "admin", env), http.StatusCreated, "the signer uploads")

	// A local reset is signed by the machine, so an administrator uploads it.
	version, head, doc = f.draftOf("admin", lab)
	doc.Version, doc.PrevHash, doc.IssuedAt = uint64(version), head, policy.NewTimestamp(time.Now())
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	machinePub := machineKey.Public().(ed25519.PublicKey)
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(machinePub), Type: policy.KeyTypeEd25519, Public: machinePub}, machineKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	f.expect(f.call(http.MethodPost, path, second.name, policy.NewEnvelope(payload, sig)), http.StatusCreated, "local reset")
}

// TestUnboundRootTakesNoLink: no machine trusts a chain whose Passkey root Portal does not bind to the member, so nothing
// joins it and the dashboard offers a new chain. A root that the member removed is still bound.
func TestUnboundRootTakesNoLink(t *testing.T) {
	f := newPortalLinkFixture(t)
	root, added := newTestPasskey(t), newTestPasskey(t)
	f.startWithImplicitRoot(root)
	f.listPasskeys(root, added)
	payload := f.passkeyDraft(added)
	link := func() response {
		return f.postLink("PASSKEY", "Passkey", added.cose, added.credID, payload, policy.SignPortalLink(f.portal, payload))
	}
	f.listPasskeys(added)
	expectProblem(t, f.askPasskeyDraft(added), http.StatusConflict, "chain_root_unbound")
	expectProblem(t, link(), http.StatusConflict, "chain_root_unbound")

	f.listPasskeys(root, added)
	if _, err := f.st.Pool().Exec(t.Context(), "UPDATE directory_users SET retired_root_key_id = $2 WHERE id = $1", f.users["owner"].id, policy.KeyIDFor(root.cose)); err != nil {
		t.Fatal(err)
	}
	f.expect(f.askPasskeyDraft(added), http.StatusOK, "draft under a retired root")
	f.expect(link(), http.StatusCreated, "link under a retired root")
	expectProblem(t, f.askPasskeyDraft(root), http.StatusUnprocessableEntity, "passkey_not_registered")
}
