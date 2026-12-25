package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// testClock is a server clock the test moves forward, so that 50 enrollments stay inside the per-minute limits.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newClockFixture(t *testing.T) (*fixture, *testClock) {
	t.Helper()
	clock := &testClock{now: time.Now()}
	return newFixtureOpts(t, nil, func(c *api.Config) { c.Now = clock.Now }), clock
}

var testVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{testPortal}}

// chainOfUser is GET /device-keys as a client reads it: the chain once, and each key's proof length.
type chainOfUser struct {
	Links []policy.Envelope `json:"links"`
	Items []struct {
		Kind        string `json:"kind"`
		ProofLength int    `json:"proofLength"`
	} `json:"items"`
}

func (f *fixture) chainOf(name string) chainOfUser {
	f.t.Helper()
	res := f.call("GET", "/api/v1/device-keys", name, nil)
	f.expect(res, http.StatusOK, "device keys")
	var c chainOfUser
	mustJSON(f.t, res.body, &c)
	return c
}

// genesisFor is the version 1 a client builds for a new machine of owner.
func genesisFor(u *user, machineID, machinePubB64 string) policy.MachinePolicy {
	return policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: machineID, MachineKeyID: policy.KeyIDFor(mustB64(machinePubB64)),
		NoiseKeyID: testNoiseKeyID, OwnerUserID: u.id.String(), Version: 1, Kind: "PERSONAL",
		Signers:       []policy.SignerChain{chainOf(u)},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{{Name: "jupyter", Protocol: "HTTP", Port: 8888}},
		Grants:        []policy.Grant{},
		IssuedAt:      policy.NewTimestamp(time.Now()),
	}
}

func mustB64(s string) []byte {
	b, err := policy.DecodeBase64URL(s)
	if err != nil {
		panic(err)
	}
	return b
}

// signRaw signs payload bytes with the user's key, with chains as given.
func (f *fixture) signRaw(u *user, raw []byte, chains []policy.ChainProof) policy.Envelope {
	f.t.Helper()
	key := policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}
	sig, err := policy.SignEd25519(key, u.priv, raw)
	if err != nil {
		f.t.Fatal(err)
	}
	env := policy.NewEnvelope(raw, sig)
	env.Chains = chains
	return env
}

// enrollCLI enrolls a machine the way hsulab connect machine enroll does (method B): the approval's proof is the chain exactly
// as GET /device-keys returned it, every entry re-sent as received.
func (f *fixture) enrollCLI(owner, name string) uuid.UUID {
	f.t.Helper()
	_, pubB64 := machineKey(f.t)
	noise := policy.EncodeBase64URL(make([]byte, 32))
	res := f.call("POST", "/api/v1/enrollments", owner, map[string]any{"name": name, "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": noise})
	f.expect(res, http.StatusCreated, "create enrollment")
	var enr struct {
		ID, MachineID, DeviceCode string
	}
	mustJSON(f.t, res.body, &enr)
	u := f.users[owner]
	chain := f.chainOf(owner)
	raw, err := policy.NewApprovalPayload(genesisFor(u, enr.MachineID, pubB64), f.machineLinkDoc(owner, pubB64, noise, name))
	if err != nil {
		f.t.Fatal(err)
	}
	env := f.signRaw(u, raw, []policy.ChainProof{{Links: chain.Links}})
	res = f.call("POST", "/api/v1/enrollments/"+enr.ID+"/approve", owner, map[string]any{"deviceCode": enr.DeviceCode, "approval": env})
	f.expect(res, http.StatusCreated, "approve enrollment (CLI)")
	return uuid.MustParse(enr.MachineID)
}

// enrollDashboard enrolls a machine the way the dashboard approves a user code (method A): the server's approval
// draft, signed as it is, with the whole chain as its proof.
func (f *fixture) enrollDashboard(owner, name string) uuid.UUID {
	f.t.Helper()
	_, pubB64 := machineKey(f.t)
	res := f.callWith("POST", "/api/v1/enrollments", "", map[string]any{
		"name": name, "kind": "PERSONAL", "publicKey": pubB64, "noiseKey": policy.EncodeBase64URL(make([]byte, 32)),
	}, nil)
	f.expect(res, http.StatusCreated, "method A create")
	var enr struct {
		UserCode string `json:"userCode"`
	}
	mustJSON(f.t, res.body, &enr)
	res = f.call("GET", "/api/v1/enrollments/by-code/"+enr.UserCode+"?kind=PERSONAL", owner, nil)
	f.expect(res, http.StatusOK, "by-code preview")
	var pv struct {
		MachineID     string `json:"machineId"`
		ApprovalDraft struct {
			Payload string `json:"payload"`
		} `json:"approvalDraft"`
	}
	mustJSON(f.t, res.body, &pv)
	env := f.signRaw(f.users[owner], mustB64(pv.ApprovalDraft.Payload), []policy.ChainProof{{Links: f.chainOf(owner).Links}})
	res = f.call("POST", "/api/v1/enrollments/"+pv.MachineID+"/approve", owner, map[string]any{"userCode": enr.UserCode, "approval": env})
	f.expect(res, http.StatusCreated, "approve enrollment (dashboard)")
	return uuid.MustParse(pv.MachineID)
}

// signNext signs the machine's next version from its draft, with the proof the draft carries, and returns the stored
// envelope's size.
func (f *fixture) signNext(owner string, machineID uuid.UUID) int {
	f.t.Helper()
	res := f.call("GET", "/api/v1/machines/"+machineID.String()+"/policy/draft", owner, nil)
	f.expect(res, http.StatusOK, "policy draft")
	var d struct {
		Version  uint64              `json:"version"`
		PrevHash string              `json:"prevHash"`
		Payload  string              `json:"payload"`
		Chains   []policy.ChainProof `json:"chains"`
	}
	mustJSON(f.t, res.body, &d)
	var doc policy.MachinePolicy
	mustJSON(f.t, mustB64(d.Payload), &doc)
	doc.Version, doc.PrevHash = d.Version, d.PrevHash
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	raw, err := jcs.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	env := f.signRaw(f.users[owner], raw, d.Chains)
	f.expect(f.call("POST", "/api/v1/machines/"+machineID.String()+"/policy", owner, env), http.StatusCreated, "upload policy")
	var size int
	if err := f.st.Pool().QueryRow(f.t.Context(), "SELECT octet_length(policy_envelope) FROM machines WHERE id = $1", machineID).Scan(&size); err != nil {
		f.t.Fatal(err)
	}
	return size
}

// verifyStored replays everything stored for owner's chain and machines as a verifier would: the chain from its root,
// then every machine's versions in order, version 1 from its approval bundle.
func (f *fixture) verifyStored(owner string, machines []uuid.UUID) {
	f.t.Helper()
	f.verifyRows(owner, machines, true)
}

// verifyRows is verifyStored; flat also requires that no stored entry carries a chain proof.
func (f *fixture) verifyRows(owner string, machines []uuid.UUID, flat bool) {
	f.t.Helper()
	ctx := f.t.Context()
	u := f.users[owner]
	chain := f.chainOf(owner)
	for i, l := range chain.Links {
		if flat && len(l.Chains) > 0 {
			f.t.Fatalf("stored entry %d carries a chain proof", i)
		}
	}
	if _, err := policy.VerifyChain(u.id.String(), chain.Links, testVerifier); err != nil {
		f.t.Fatalf("stored chain does not replay: %v", err)
	}
	for _, id := range machines {
		var pub []byte
		if err := f.st.Pool().QueryRow(ctx, "SELECT public_key FROM machines WHERE id = $1", id).Scan(&pub); err != nil {
			f.t.Fatal(err)
		}
		rows, err := f.st.Pool().Query(ctx, "SELECT envelope FROM machine_policy_versions WHERE machine_id = $1 ORDER BY version", id)
		if err != nil {
			f.t.Fatal(err)
		}
		var envs [][]byte
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				f.t.Fatal(err)
			}
			envs = append(envs, raw)
		}
		rows.Close()
		state := policy.NewMachineState(id.String(), policy.KeyIDFor(pub), []policy.SignerChain{chainOf(u)})
		for v, raw := range envs {
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				f.t.Fatal(err)
			}
			var doc policy.MachinePolicy
			if v == 0 {
				_, state, err = state.AcceptApproval(env, testVerifier, time.Time{})
			} else {
				doc, state, err = state.AcceptPolicy(env, testVerifier, time.Now())
			}
			if err != nil {
				f.t.Fatalf("machine %s version %d does not verify: %v (%+v)", id, v+1, err, doc.Version)
			}
		}
	}
}

// TestChainSizeStaysFlat (perf 2026-12-09, fix 1): 50 enrollments by one person, through the CLI path and through the
// dashboard path. Each stored entry stays the same size (no nested proofs), a signed version carries only the prefix
// its signer needs whatever the machine count, and every stored chain entry and policy version still verifies.
func TestChainSizeStaysFlat(t *testing.T) {
	for _, path := range []string{"cli", "dashboard"} {
		t.Run(path, func(t *testing.T) {
			f, clock := newClockFixture(t)
			enroll := f.enrollCLI
			if path == "dashboard" {
				enroll = f.enrollDashboard
			}
			const n = 50
			var machines []uuid.UUID
			var first, last int
			var entrySizes []int
			for i := range n {
				clock.advance(time.Minute)
				id := enroll("owner", "m"+string(rune('a'+i/26))+string(rune('a'+i%26)))
				machines = append(machines, id)
				var size int
				if err := f.st.Pool().QueryRow(t.Context(),
					"SELECT octet_length(link_envelope) FROM user_device_keys WHERE user_id = $1 ORDER BY chain_seq DESC LIMIT 1",
					f.users["owner"].id).Scan(&size); err != nil {
					t.Fatal(err)
				}
				entrySizes = append(entrySizes, size)
				if i == 0 {
					first = f.signNext("owner", id)
				}
			}
			last = f.signNext("owner", machines[n-1])
			t.Logf("%s: MACHINE entry %d B (first) .. %d B (last); signed version %d B after 1 machine, %d B after %d",
				path, entrySizes[0], entrySizes[n-1], first, last, n)
			for i, size := range entrySizes {
				if size > 4096 || size > entrySizes[0]+256 {
					t.Fatalf("MACHINE entry %d is %d B (first %d B): stored entries grow", i, size, entrySizes[0])
				}
			}
			if last > 8192 || last > first+256 {
				t.Fatalf("a signed version is %d B after %d machines and %d B after one: proofs grow with machines", last, n, first)
			}
			f.verifyStored("owner", machines)
		})
	}
}

// TestMigrationFlattensChainEntries (migration 00046): rows stored with nested proofs, as releases before it stored
// them (each MACHINE entry holding the chain before it, every proof link holding its own), are rewritten to flat
// entries and flat proofs. Every entry and policy version verifies before and after, the sizes shrink, and new
// enrollments and versions work on the rewritten chain.
func TestMigrationFlattensChainEntries(t *testing.T) {
	st, finish := storetest.OpenAt(t, 45)
	// Today's enrollment handler allocates a lease in the same transaction.
	// Supply only its real table while seeding v45, then restore the exact
	// old schema so the actual upgrade must backfill every legacy machine.
	section := func(name string, up bool) string {
		t.Helper()
		migration, err := os.ReadFile(filepath.Join(storetest.MigrationsDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		before, after, ok := strings.Cut(string(migration), "-- +goose Down")
		if !ok {
			t.Fatal("missing rollback in " + name)
		}
		if up {
			return before
		}
		return after
	}
	// 00052 lets the allocator choose the host number, as the handler now does.
	down := section("00049_mesh_leases.sql", false)
	var err error
	for _, name := range []string{"00049_mesh_leases.sql", "00052_mesh_random_leases.sql"} {
		if _, err = st.Pool().Exec(t.Context(), section(name, true)); err != nil {
			t.Fatal(err)
		}
	}
	// The policy handler records the member who signed a grant (00054), and the directory names a retired root (00055).
	if _, err = st.Pool().Exec(t.Context(), "ALTER TABLE machine_grants ADD COLUMN introduced_by_user_id uuid; ALTER TABLE directory_users ADD COLUMN retired_root_key_id text"); err != nil {
		t.Fatal(err)
	}
	down += "; ALTER TABLE machine_grants DROP COLUMN introduced_by_user_id; ALTER TABLE directory_users DROP COLUMN retired_root_key_id;"
	f := newFixtureOn(t, st, nil, nil, nil)
	ctx := t.Context()
	var machines []uuid.UUID
	for i := range 4 {
		id := f.enrollCLI("owner", "old-"+string(rune('a'+i)))
		f.signNext("owner", id)
		machines = append(machines, id)
	}
	owner := f.users["owner"].id
	// The shape before 00046: every MACHINE entry keeps the proof its approval carried, and that proof's links are the
	// stored entries before it, nested proofs and all. Policy envelopes carry those nested entries in their proofs.
	rows, err := st.Pool().Query(ctx, "SELECT id, kind, link_envelope FROM user_device_keys WHERE user_id = $1 ORDER BY chain_seq", owner)
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		id   uuid.UUID
		kind string
		env  policy.Envelope
	}
	var entries []entry
	for rows.Next() {
		var e entry
		var raw []byte
		if err := rows.Scan(&e.id, &e.kind, &raw); err != nil {
			t.Fatal(err)
		}
		if e.env, err = policy.DecodeEnvelope(raw); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	rows.Close()
	nested := make([]policy.Envelope, len(entries))
	var sizes []int
	for i, e := range entries {
		nested[i] = e.env
		if e.kind == "MACHINE" {
			nested[i].Chains = []policy.ChainProof{{Links: append([]policy.Envelope(nil), nested[:i]...)}}
		}
		raw, err := nested[i].Canonical()
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, len(raw))
		if _, err := st.Pool().Exec(ctx, "UPDATE user_device_keys SET link_envelope = $1 WHERE id = $2", raw, e.id); err != nil {
			t.Fatal(err)
		}
	}
	if sizes[len(sizes)-1] < 2*sizes[len(sizes)-2]-1024 {
		t.Fatalf("the seeded entries do not double (%v): not the shape before 00046", sizes)
	}
	nestEnvelope := func(table, column, where string, args ...any) {
		t.Helper()
		rows, err := st.Pool().Query(ctx, "SELECT ctid::text, "+column+" FROM "+table+" WHERE "+where, args...)
		if err != nil {
			t.Fatal(err)
		}
		type up struct {
			ctid string
			raw  []byte
		}
		var ups []up
		for rows.Next() {
			var ctid string
			var raw []byte
			if err := rows.Scan(&ctid, &raw); err != nil {
				t.Fatal(err)
			}
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			for p := range env.Chains {
				for l := range env.Chains[p].Links {
					if l < len(nested) {
						env.Chains[p].Links[l] = nested[l]
					}
				}
			}
			out, err := env.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			ups = append(ups, up{ctid, out})
		}
		rows.Close()
		for _, u := range ups {
			if _, err := st.Pool().Exec(ctx, "UPDATE "+table+" SET "+column+" = $1 WHERE ctid = $2::tid", u.raw, u.ctid); err != nil {
				t.Fatal(err)
			}
		}
	}
	nestEnvelope("machines", "policy_envelope", "owner_user_id = $1", owner)
	nestEnvelope("machine_policy_versions", "envelope", "true")
	nestEnvelope("machine_enrollments", "genesis_policy", "genesis_policy IS NOT NULL")
	f.verifyRows("owner", machines, false)

	before := totalBytes(t, f)
	if _, err = st.Pool().Exec(ctx, down); err != nil {
		t.Fatal(err)
	}
	finish()
	for _, id := range machines {
		var host int
		if err = st.Pool().QueryRow(ctx, "SELECT host_number FROM mesh_leases WHERE machine_id = $1", id).Scan(&host); err != nil || host < 256 {
			t.Fatalf("missing migrated lease: %v", err)
		}
	}
	after := totalBytes(t, f)
	t.Logf("stored chain and envelope bytes: %d before 00046, %d after", before, after)
	if after >= before {
		t.Fatalf("00046 did not shrink the stored rows: %d -> %d", before, after)
	}
	var withChains int
	if err := st.Pool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM user_device_keys WHERE position('"chains"'::bytea IN link_envelope) > 0)`).Scan(&withChains); err != nil {
		t.Fatal(err)
	}
	if withChains != 0 {
		t.Fatalf("%d stored entries still carry a chain proof", withChains)
	}
	for _, q := range []string{
		"SELECT policy_envelope FROM machines WHERE policy_envelope IS NOT NULL",
		"SELECT envelope FROM machine_policy_versions",
		"SELECT genesis_policy FROM machine_enrollments WHERE genesis_policy IS NOT NULL",
	} {
		rows, err := st.Pool().Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range env.Chains {
				for _, l := range p.Links {
					if len(l.Chains) > 0 {
						t.Fatalf("%s: a proof link still carries a proof", q)
					}
				}
			}
		}
		rows.Close()
	}
	f.verifyStored("owner", machines)
	// The rewritten chain takes new entries and versions.
	id := f.enrollCLI("owner", "new-a")
	f.signNext("owner", id)
	f.signNext("owner", machines[0])
	f.verifyStored("owner", append(machines, id))
	// And refuses a nested entry from now on.
	if _, err := st.Pool().Exec(ctx, `UPDATE user_device_keys SET link_envelope = $1 WHERE user_id = $2 AND chain_seq = 0`,
		[]byte(`{"chains":[],"payload":"e30","signatures":[]}`), owner); err == nil {
		t.Fatal("an entry with a chain proof was stored")
	}
}

// totalBytes sums the stored chain entries and policy envelopes.
func totalBytes(t *testing.T, f *fixture) int64 {
	t.Helper()
	var n int64
	if err := f.st.Pool().QueryRow(t.Context(), `SELECT
		(SELECT COALESCE(sum(octet_length(link_envelope)), 0) FROM user_device_keys) +
		(SELECT COALESCE(sum(octet_length(policy_envelope)), 0) FROM machines) +
		(SELECT COALESCE(sum(octet_length(envelope)), 0) FROM machine_policy_versions) +
		(SELECT COALESCE(sum(octet_length(genesis_policy)), 0) FROM machine_enrollments)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
