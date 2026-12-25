package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// afterReader runs start once, before the first read of its body.
type afterReader struct {
	io.Reader
	start func()
}

func (r *afterReader) Read(p []byte) (int, error) {
	if r.start != nil {
		r.start()
		r.start = nil
	}
	return r.Reader.Read(p)
}

// callSlowly posts body as name and runs between after the server admitted the request and before it gets the body. The server
// answers Expect: 100-continue only when the handler reads the body, and the client sends the body only after that.
func (f *fixture) callSlowly(name, path string, body any, between func()) response {
	f.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodPost, f.ts.URL+path, &afterReader{bytes.NewReader(raw), between})
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.token(name, nil))
	req.Header.Set("Expect", "100-continue")
	transport := &http.Transport{ExpectContinueTimeout: time.Minute}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return response{status: resp.StatusCode, body: answer, header: resp.Header}
}

// refusedAfterSignOut checks that a request stores nothing when the sign-in of name ends while its body is on the way. The
// sign-in is good again afterwards.
func (f *fixture) refusedAfterSignOut(name, path string, body any) {
	f.t.Helper()
	r := f.callSlowly(name, path, body, func() {
		if err := f.st.Queries().UpsertRevokedSession(f.t.Context(), db.UpsertRevokedSessionParams{
			Sid: f.users[name].sid, ExpiresAt: pgTimestampOf(time.Now().Add(time.Hour)),
		}); err != nil {
			f.t.Error(err)
		}
	})
	expectProblem(f.t, r, http.StatusUnauthorized, "session_revoked")
	f.exec("DELETE FROM directory_revoked_sessions WHERE sid = $1", f.users[name].sid)
}

// inChain has Portal add p to the owner's chain and returns the chain's links.
func (f *portalLinkFixture) inChain(p *testPasskey) []policy.Envelope {
	f.t.Helper()
	f.expect(f.add(p), http.StatusCreated, "Passkey in the chain")
	return (&signingFixture{fixture: f.fixture}).ownerChain()
}

// TestSlowBodyStoresNoKey: a request may send its body long after it was admitted. A Passkey that was removed, or a
// sign-in that ended, in between adds no key on any route.
func TestSlowBodyStoresNoKey(t *testing.T) {
	routes := map[string]func(f *portalLinkFixture, p *testPasskey) (string, any){
		"Portal link": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			payload := f.passkeyDraft(p)
			return "/api/v1/device-keys", map[string]any{
				"kind": "PASSKEY", "label": "Passkey", "publicKey": policy.EncodeBase64URL(p.cose), "credentialId": policy.EncodeBase64URL(p.credID),
				"link": policy.NewEnvelope(payload, policy.SignPortalLink(f.portal, payload)),
			}
		},
		"chain reset": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			return "/api/v1/device-keys/reset", map[string]any{
				"chainRoot": f.signedRoot(p),
			}
		},
		"first root": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			f.emptyOwnerChain()
			return "/api/v1/device-keys", map[string]any{
				"chainRoot": f.signedRoot(p),
			}
		},
		"first computer": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			f.emptyOwnerChain()
			u, cli := &pkUser{id: f.users["owner"].id, passkey: p}, newCLIKey(f.t)
			payload := linkPayload(f.t, u, cli, 1, "", "laptop")
			return "/api/v1/device-keys", passkeyRootBody(f.t, u, cli, payload, p.assert(f.t, payload, 0, "", ""))
		},
		"browser key on an empty chain": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			f.emptyOwnerChain()
			return "/api/v1/session-keys", map[string]any{
				"delegation":  delegation(f.t, p, newSessionKey(f.t), "browser", time.Now(), time.Now().Add(time.Hour)),
				"passkeyRoot": map[string]any{"credentialId": policy.EncodeBase64URL(p.credID), "publicKey": policy.EncodeBase64URL(p.cose)},
			}
		},
		"terminal key": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			sf := &signingFixture{fixture: f.fixture, offset: &atomic.Int64{}}
			machine := f.enrollMachine("owner", "desk", "PERSONAL")
			f.inChain(p)
			f.expect(f.uploadPolicy("owner", machine, "owner", func(d *policy.MachinePolicy) {
				d.SSH.Enabled, d.SSH.PortalCert = true, true
			}), http.StatusCreated, "enable portal cert")
			payload, _ := sf.terminalDoc(machine.String(), time.Now())
			return "/api/v1/terminal-keys", map[string]any{"envelope": policy.NewEnvelope(payload, p.assert(f.t, payload, 0, "", ""))}
		},
		"enrollment approval": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			links := f.inChain(p)
			owner := f.users["owner"]
			_, pub := machineKey(f.t)
			noise := policy.EncodeBase64URL(make([]byte, 32))
			r := f.call(http.MethodPost, "/api/v1/enrollments", "owner", map[string]any{"name": "desk", "kind": "PERSONAL", "publicKey": pub, "noiseKey": noise})
			f.expect(r, http.StatusCreated, "create enrollment")
			var enr struct{ ID, MachineID, DeviceCode string }
			mustJSON(f.t, r.body, &enr)
			return "/api/v1/enrollments/" + enr.ID + "/approve", map[string]any{
				"deviceCode": enr.DeviceCode,
				"approval": signedBy(f.t, p, policy.EnrollmentApproval{
					Type: policy.TypeEnrollmentApproval, MachineLink: f.machineLinkDoc("owner", pub, noise, "desk"),
					Genesis: policy.MachinePolicy{
						Type: policy.TypeMachinePolicy, MachineID: enr.MachineID, MachineKeyID: keyIDOfB64(f.t, pub), NoiseKeyID: testNoiseKeyID,
						OwnerUserID: owner.id.String(), Version: 1, Kind: "PERSONAL", Signers: []policy.SignerChain{chainOf(owner)},
						AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
						SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
						Services:      []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
					},
				}, links),
			}
		},
		"machine link": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			// A new chain has no entry for a machine of the old one.
			machine, key := f.enrollMachineKey("owner", "desk", "PERSONAL")
			f.emptyOwnerChain()
			f.users["owner"].rootLink = policy.Envelope{}
			f.registerChainRoot("owner")
			f.inChain(p)
			pub := policy.EncodeBase64URL(key.Public().(ed25519.PublicKey))
			env := signedBy(f.t, p, f.machineLinkDoc("owner", pub, policy.EncodeBase64URL(make([]byte, 32)), "desk"), nil)
			env.Chains = nil
			return "/api/v1/machines/" + machine.String() + "/machine-links", env
		},
		"computer waiting for approval": func(f *portalLinkFixture, p *testPasskey) (string, any) {
			f.inChain(p)
			code, payload := f.waitingComputer()
			return "/api/v1/device-keys/pending/" + code + "/link", map[string]any{
				"link": policy.NewEnvelope(payload, p.assert(f.t, payload, 0, "", "")),
			}
		},
	}
	const stored = "SELECT (SELECT count(*) FROM user_device_keys) + (SELECT count(*) FROM session_keys) + (SELECT count(*) FROM terminal_keys)"
	for name, route := range routes {
		t.Run(name, func(t *testing.T) {
			f := newPortalLinkFixture(t)
			passkey := newTestPasskey(t)
			f.listPasskeys(passkey)
			path, body := route(f, passkey)
			keys := f.count(stored)
			expectProblem(t, f.callSlowly("owner", path, body, func() { f.listPasskeys() }), http.StatusUnprocessableEntity, "passkey_not_registered")
			f.listPasskeys(passkey)
			f.refusedAfterSignOut("owner", path, body)
			if n := f.count(stored); n != keys {
				t.Fatalf("%d keys, want %d: a refused request stored one", n, keys)
			}
			// The same request is good while the Passkey is listed and the sign-in lasts.
			f.expect(f.callSlowly("owner", path, body, func() {}), http.StatusCreated, name)
		})
	}
}

// TestSlowBodyStoresNoDocument: the same for the routes that store any other signed document. The two that only an
// administrator uses are checked where their documents are made (join tokens, machine groups).
func TestSlowBodyStoresNoDocument(t *testing.T) {
	for name, route := range signedRequests {
		t.Run(name, func(t *testing.T) {
			sf := newSigningFixture(t)
			path, body := route(t, sf)
			sf.refusedAfterSignOut("owner", path, body)
			if r := sf.callSlowly("owner", path, body, func() {}); r.status >= http.StatusMultipleChoices {
				t.Fatalf("the same request while signed in: %d %s", r.status, r.body)
			}
		})
	}
}

// signedRoot is a chain root for the owner that p signs now.
func (f *portalLinkFixture) signedRoot(p *testPasskey) policy.Envelope {
	f.t.Helper()
	payload := chainRootDocFor(f.t, &pkUser{id: f.users["owner"].id}, p, time.Now())
	return policy.NewEnvelope(payload, p.assert(f.t, payload, 0, "", ""))
}

func (f *portalLinkFixture) emptyOwnerChain() {
	f.t.Helper()
	if _, err := f.st.Pool().Exec(f.t.Context(), "DELETE FROM user_device_keys WHERE user_id = $1", f.users["owner"].id); err != nil {
		f.t.Fatal(err)
	}
}

// TestRevocationWaitsForALink: a revocation takes the chain lock like every other change. A link that the key signed
// just before is then part of the chain, so the documents name an old position and are refused; the new preview revokes
// the key after its last link.
func TestRevocationWaitsForALink(t *testing.T) {
	f, owner, phoneID, preview, _ := phoneRevocation(t)
	ctx := t.Context()
	signed := func(preview []byte) map[string]any {
		return revocationRequest(t, preview, nil, func(payload []byte) policy.Signature {
			sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(owner.pub), Type: policy.KeyTypeEd25519, Public: owner.pub}, owner.priv, payload)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		})
	}
	tx, err := f.st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	if err := q.LockDeviceChain(ctx, owner.id.String()); err != nil {
		t.Fatal(err)
	}
	body := signed(preview)
	answer := make(chan response, 1)
	go func() { answer <- f.call(http.MethodPost, "/api/v1/device-keys/"+phoneID+"/revoke", "owner", body) }()
	select {
	case r := <-answer:
		t.Fatalf("the revocation did not wait for the chain lock: %d %s", r.status, r.body)
	case <-time.After(300 * time.Millisecond):
	}
	rows, err := q.ListDeviceKeysForUser(ctx, owner.id)
	if err != nil {
		t.Fatal(err)
	}
	head, err := devicechain.HeadAtChainSeq(rows, 2)
	if err != nil {
		t.Fatal(err)
	}
	phone, late := rows[1], newCLIKey(t)
	payload := linkPayload(t, &pkUser{id: owner.id}, late, 2, head, "late")
	raw, err := policy.NewEnvelope(payload, policy.Signature{Type: policy.KeyTypeEd25519, KeyID: policy.KeyIDFor(phone.PublicKey), Signature: "AA"}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: owner.id, Kind: "CLI", PublicKey: late.pub, Label: "late", ChainSeq: 2, LinkEnvelope: raw,
		SignedByID: uuid.NullUUID{UUID: phone.ID, Valid: true}, Signature: []byte{0},
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-answer; r.status != http.StatusUnprocessableEntity {
		t.Fatalf("a revocation at an old position: %d %s", r.status, r.body)
	}
	fresh := f.call(http.MethodGet, "/api/v1/device-keys/"+phoneID+"/revoke-preview", "owner", nil)
	f.expect(fresh, http.StatusOK, "new preview")
	var plan struct {
		Seq int `json:"revokedAtChainSeq"`
	}
	mustJSON(t, fresh.body, &plan)
	if plan.Seq != 3 {
		t.Fatalf("the new preview revokes at %d, want 3", plan.Seq)
	}
}
