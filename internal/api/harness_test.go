package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

const (
	testIssuer   = "https://portal.hsulab.net"
	testAudience = "https://connect.hsulab.net"
	testPortal   = "https://portal.hsulab.net"
	testKid      = "test-kid-1"
)

// fixture is a running API with a migrated database and Portal test keys (public, deterministic-free).
type fixture struct {
	t       *testing.T
	st      *store.Store
	srv     *api.Server
	ts      *httptest.Server
	jwtKey  *ecdsa.PrivateKey
	users   map[string]*user
	roleLab uuid.UUID
	now     time.Time
}

// user is a directory user with a CLI device key (chain root registered through the API).
type user struct {
	id    uuid.UUID
	name  string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	dkID  uuid.UUID
	sid   string
	admin bool
	// rootLink is the signed chain root; policy documents signed by this user carry it as proof.
	rootLink policy.Envelope
}

// testNoiseKeyID is the key ID of the Noise key used by every test device and machine.
var testNoiseKeyID = policy.KeyIDFor(make([]byte, 32))

// chainOf pins the user's chain (its self-signed root) as a policy signer.
func chainOf(u *user) policy.SignerChain {
	return policy.SignerChain{UserID: u.id.String(), RootKeyID: policy.KeyIDFor(u.pub)}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, nil)
}

// newFixtureWith builds the fixture; signer (may be nil) provides SSH certificates.
func newFixtureWith(t *testing.T, signer api.SSHSigner) *fixture {
	t.Helper()
	return newFixtureOpts(t, signer, nil)
}

// newFixtureOpts is newFixtureWith with a hook that changes the server configuration before it starts.
func newFixtureOpts(t *testing.T, signer api.SSHSigner, mutate func(*api.Config)) *fixture {
	t.Helper()
	return newFixtureMetrics(t, signer, mutate, nil)
}

// newFixtureMetrics is newFixtureOpts with a metrics source (the relay's samples).
func newFixtureMetrics(t *testing.T, signer api.SSHSigner, mutate func(*api.Config), metrics api.MetricsSource) *fixture {
	t.Helper()
	return newFixtureOn(t, storetest.Open(t), signer, mutate, metrics)
}

// newFixtureOn is the fixture on a given store (a migration test seeds an older schema version first).
func newFixtureOn(t *testing.T, st *store.Store, signer api.SSHSigner, mutate func(*api.Config), metrics api.MetricsSource) *fixture {
	t.Helper()
	return newFixtureDeps(t, api.Deps{Store: st, SSH: signer, Metrics: metrics}, mutate)
}

func newFixtureDeps(t *testing.T, deps api.Deps, mutate func(*api.Config)) *fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := auth.NewVerifier(auth.VerifierConfig{Issuer: testIssuer, Audience: testAudience},
		auth.StaticKeys{testKid: &key.PublicKey}, nil)
	cfg := api.Config{
		Audience:        testAudience,
		Issuer:          testIssuer,
		CORSOrigin:      testPortal,
		WebAuthnRPID:    "portal.hsulab.net",
		WebAuthnOrigins: []string{testPortal},
		ActionTokenKey:  bytes.Repeat([]byte{7}, 32),
		PublicAPIBase:   "https://connect.hsulab.net/api/v1",
		PortalOrigin:    testPortal,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	deps.Verifier = verifier
	srv := api.New(cfg, deps)
	f := &fixture{t: t, st: deps.Store, srv: srv, jwtKey: key, users: map[string]*user{}, now: time.Now()}
	f.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(f.ts.Close)
	f.seedDirectory()
	return f
}

// seedDirectory creates the test directory: owner, grantee, other member, admin, disabled user and
// a user whose session was revoked. Role "lab-members" is held by the grantee.
func (f *fixture) seedDirectory() {
	ctx := f.t.Context()
	q := f.st.Queries()
	f.roleLab = uuid.New()
	if err := q.UpsertDirectoryRole(ctx, db.UpsertDirectoryRoleParams{ID: f.roleLab, Name: "lab-members"}); err != nil {
		f.t.Fatal(err)
	}
	specs := []struct {
		name   string
		status string
		admin  bool
		roles  []uuid.UUID
	}{
		{"owner", "ACTIVE", false, nil},
		{"grantee", "ACTIVE", false, []uuid.UUID{f.roleLab}},
		{"member", "ACTIVE", false, nil},
		{"admin", "ACTIVE", true, nil},
		{"disabled", "ACTIVE", false, nil},
		{"revoked", "ACTIVE", false, nil},
	}
	for _, s := range specs {
		u := &user{id: uuid.New(), name: s.name, admin: s.admin, sid: "sid-" + s.name}
		u.pub, u.priv, _ = ed25519.GenerateKey(rand.Reader)
		if err := q.UpsertDirectoryUser(ctx, db.UpsertDirectoryUserParams{ID: u.id, Username: s.name, Status: s.status, RoleIds: append([]uuid.UUID{}, s.roles...)}); err != nil {
			f.t.Fatal(err)
		}
		f.users[s.name] = u
	}
	for name := range f.users {
		f.registerChainRoot(name)
	}
	// Administrator status comes from the directory mirror (admin flag), never from a role name.
	if _, err := f.st.Pool().Exec(ctx, "UPDATE directory_users SET admin = true WHERE username = 'admin'"); err != nil {
		f.t.Fatal(err)
	}
	// Lab signers must have a Passkey root that Portal lists (adminset.Pins, M3/H3). The admin's seeded root is marked
	// as a Passkey row, and the directory mirror lists it as the user's passkey.
	admin := f.users["admin"]
	if _, err := f.st.Pool().Exec(ctx, "UPDATE user_device_keys SET kind = 'PASSKEY' WHERE id = $1", admin.dkID); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.Pool().Exec(ctx, "UPDATE directory_users SET has_passkey = true, passkey_key_ids = $2 WHERE id = $1",
		admin.id, []string{policy.KeyIDFor(admin.pub)}); err != nil {
		f.t.Fatal(err)
	}
	// Disable one user and revoke the session of another, after their chains are registered.
	if _, err := f.st.Pool().Exec(ctx, "UPDATE directory_users SET status = 'DISABLED' WHERE username = 'disabled'"); err != nil {
		f.t.Fatal(err)
	}
	if err := q.UpsertRevokedSession(ctx, db.UpsertRevokedSessionParams{Sid: "sid-revoked", ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(time.Hour), Valid: true}}); err != nil {
		f.t.Fatal(err)
	}
}

// registerChainRoot seeds a user's chain with the self-signed CLI root of their CLI key. Since M3 (PROTOCOL.md
// 12.1c) the API refuses a CLI root (TestCLIRootRefused), so the fixture writes the row an earlier release stored.
func (f *fixture) registerChainRoot(name string) {
	u := f.users[name]
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: 0, PrevHash: "",
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(u.pub), Type: "ed25519", PublicKey: policy.EncodeBase64URL(u.pub), Label: "laptop"},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)),
		Label:    "laptop",
	}
	env := f.signEd(u, link)
	u.rootLink = env
	canonical, err := env.Canonical()
	if err != nil {
		f.t.Fatal(err)
	}
	root, err := f.st.Queries().InsertDeviceKeyInGeneration(f.t.Context(), db.InsertDeviceKeyInGenerationParams{
		UserID: u.id, Kind: "CLI", PublicKey: u.pub, Label: "laptop", ChainSeq: 0, LinkEnvelope: canonical, ChainGeneration: 1,
	})
	if err != nil {
		f.t.Fatalf("seed chain root for %s: %v", name, err)
	}
	u.dkID = root.ID
}

// signEd signs a document with an Ed25519 user key and returns the envelope as a JSON-ready value.
func (f *fixture) signEd(u *user, doc any) policy.Envelope {
	payload, err := jcs.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	key := policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}
	sig, err := policy.SignEd25519(key, u.priv, payload)
	if err != nil {
		f.t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	if u.rootLink.Payload != "" {
		// Machine policy is signed by the chain root, which proves its own membership.
		env.Chains = []policy.ChainProof{{Links: []policy.Envelope{u.rootLink}}}
	}
	return env
}

// token issues an ES256 access token for a directory user.
func (f *fixture) token(name string, mutate func(map[string]any)) string {
	u := f.users[name]
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": u.id.String(), "username": name,
		"roles": []string{}, "admin": u.admin, "sid": u.sid, "iat": now, "auth_time": now, "amr": []string{"passkey"}, "exp": now + 300,
	}
	if mutate != nil {
		mutate(claims)
	}
	return signJWT(f.t, f.jwtKey, map[string]any{"alg": "ES256", "kid": testKid, "typ": "JWT"}, claims)
}

func signJWT(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// response is a finished HTTP exchange.
type response struct {
	status int
	body   []byte
	header http.Header
}

// call sends a request as the named user (empty name means no token).
func (f *fixture) call(method, path, name string, body any) response {
	return f.callWith(method, path, name, body, nil)
}

func (f *fixture) callWith(method, path, name string, body any, headers map[string]string) response {
	f.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, f.ts.URL+path, reader)
	if err != nil {
		f.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if name != "" {
		req.Header.Set("Authorization", "Bearer "+f.token(name, nil))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return response{status: resp.StatusCode, body: raw, header: resp.Header}
}

func (f *fixture) expect(r response, status int, what string) {
	f.t.Helper()
	if r.status != status {
		f.t.Fatalf("%s: status %d, want %d; body %s", what, r.status, status, r.body)
	}
}

func mustJSON(t *testing.T, raw []byte, out any) {
	t.Helper()
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}

// machineKey makes a fresh Ed25519 machine key and returns its base64url public key.
func machineKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, policy.EncodeBase64URL(pub)
}

// machineLinkDoc is the MACHINE device link for the owner's live chain at its next position. The link names the
// machine's Ed25519 key and Noise key. The enrollment approval embeds it (PROTOCOL.md 12.1a).
func (f *fixture) machineLinkDoc(owner, machinePubB64, noiseB64, label string) policy.DeviceLink {
	f.t.Helper()
	u := f.users[owner]
	list := f.call("GET", "/api/v1/device-keys", owner, nil)
	f.expect(list, http.StatusOK, "device keys for machine link")
	var keys struct {
		Links []policy.Envelope `json:"links"`
	}
	mustJSON(f.t, list.body, &keys)
	position := len(keys.Links)
	if position == 0 {
		f.t.Fatalf("owner %s has no chain", owner)
	}
	lastRaw, err := policy.DecodeBase64URL(keys.Links[position-1].Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	head, err := policy.ChainEntryHash(lastRaw)
	if err != nil {
		f.t.Fatal(err)
	}
	return policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: u.id.String(), ChainSeq: uint64(position), PrevHash: head,
		NewKey:   policy.SignerRef{KeyID: keyIDOfB64(f.t, machinePubB64), Type: "ed25519", PublicKey: machinePubB64},
		NoiseKey: noiseB64, Label: label, Kind: policy.KindMachine,
	}
}

// approvalFor signs the enrollment approval bundle (genesis and MACHINE link) with the user's signing key. The
// user's root link is attached as the chain proof, so the bundle verifies against a pinned root.
func (f *fixture) approvalFor(u *user, genesis policy.MachinePolicy, link policy.DeviceLink) policy.Envelope {
	f.t.Helper()
	return f.signEd(u, policy.EnrollmentApproval{Type: policy.TypeEnrollmentApproval, Genesis: genesis, MachineLink: link})
}

// enrollMachine runs the enrollment flow for owner (a directory user) and returns the machine ID.
func (f *fixture) enrollMachine(owner, name, kind string) uuid.UUID {
	f.t.Helper()
	id, _ := f.enrollMachineKey(owner, name, kind)
	return id
}

// enrollMachineKey enrolls a machine and returns its ID with the machine's private key, so a test can
// sign as the machine (a local reset-lock version).
func (f *fixture) enrollMachineKey(owner, name, kind string) (uuid.UUID, ed25519.PrivateKey) {
	f.t.Helper()
	priv, pubB64 := machineKey(f.t)
	noise := make([]byte, 32)
	res := f.call("POST", "/api/v1/enrollments", owner, map[string]any{"name": name, "kind": kind, "publicKey": pubB64, "noiseKey": policy.EncodeBase64URL(noise)})
	f.expect(res, http.StatusCreated, "create enrollment")
	var enr struct {
		ID         string `json:"id"`
		MachineID  string `json:"machineId"`
		DeviceCode string `json:"deviceCode"`
	}
	mustJSON(f.t, res.body, &enr)
	u := f.users[owner]
	genesis := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: enr.MachineID, MachineKeyID: keyIDOfB64(f.t, pubB64), NoiseKeyID: testNoiseKeyID,
		OwnerUserID: u.id.String(),
		Version:     1, PrevHash: "", Kind: kind,
		Signers:       []policy.SignerChain{chainOf(u)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: true}},
		Grants:        []policy.Grant{},
		IssuedAt:      policy.NewTimestamp(time.Now()),
	}
	env := f.approvalFor(u, genesis, f.machineLinkDoc(owner, pubB64, policy.EncodeBase64URL(noise), name))
	res = f.call("POST", "/api/v1/enrollments/"+enr.ID+"/approve", owner, map[string]any{"deviceCode": enr.DeviceCode, "approval": env})
	f.expect(res, http.StatusCreated, "approve enrollment")
	return uuid.MustParse(enr.MachineID), priv
}

// currentPolicy reads the stored head of a machine via its policy draft endpoint (owner or admin).
func (f *fixture) draftOf(name string, machineID uuid.UUID) (version int, head string, doc policy.MachinePolicy) {
	f.t.Helper()
	res := f.call("GET", "/api/v1/machines/"+machineID.String()+"/policy/draft", name, nil)
	f.expect(res, http.StatusOK, "policy draft")
	var d struct {
		Version  int    `json:"version"`
		PrevHash string `json:"prevHash"`
		Payload  string `json:"payload"`
	}
	mustJSON(f.t, res.body, &d)
	raw, err := policy.DecodeBase64URL(d.Payload)
	if err != nil {
		f.t.Fatal(err)
	}
	mustJSON(f.t, raw, &doc)
	return d.Version, d.PrevHash, doc
}

// keyIDOfB64 returns the machine key ID for a base64url Ed25519 public key.
func keyIDOfB64(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := policy.DecodeBase64URL(b64)
	if err != nil {
		t.Fatal(err)
	}
	return policy.KeyIDFor(raw)
}
