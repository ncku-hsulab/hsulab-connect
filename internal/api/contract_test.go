package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestAdminReducesAnyMachine: an administrator may reduce access on a personal machine (T-B1 follow-up).
func TestAdminReducesAnyMachine(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/reductions", "admin", map[string]any{"kind": "disable_ssh", "target": ""})
	f.expect(r, http.StatusCreated, "admin reduction on personal machine")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/reductions", "member", map[string]any{"kind": "disable_ssh", "target": ""})
	f.expect(r, http.StatusNotFound, "member has no visibility")
}

// TestMachineDetailContract: the detail carries the policy summary, keys, the caller's grant ID and relayHealthy.
func TestMachineDetailContract(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil)
	f.expect(r, http.StatusOK, "owner detail")
	var d struct {
		MachineKey       string  `json:"machineKey"`
		MachineKeyID     string  `json:"machineKeyId"`
		NoiseKey         *string `json:"noiseKey"`
		GrantID          *string `json:"grantId"`
		AutoUpdate       bool    `json:"autoUpdate"`
		RelayHealthy     bool    `json:"relayHealthy"`
		AppliedPolicyVer *int64  `json:"appliedPolicyVersion"`
		Policy           *struct {
			SSH struct {
				Enabled bool `json:"enabled"`
			} `json:"ssh"`
			Signers []struct {
				Name string `json:"name"`
			} `json:"signers"`
		} `json:"policy"`
	}
	mustJSON(t, r.body, &d)
	if d.MachineKey == "" || d.MachineKeyID == "" || d.NoiseKey == nil || d.GrantID == nil || *d.GrantID != "owner" {
		t.Fatalf("detail keys or grant id wrong: %s", r.body)
	}
	if !d.AutoUpdate || d.RelayHealthy {
		t.Fatalf("autoUpdate default or relayHealthy without heartbeat wrong: %s", r.body)
	}
	if d.Policy == nil || len(d.Policy.Signers) != 1 || d.Policy.Signers[0].Name != "owner" {
		t.Fatalf("policy summary wrong: %s", r.body)
	}
	member := f.call("GET", "/api/v1/machines/"+gpu.String(), "member", nil)
	f.expect(member, http.StatusNotFound, "member sees no personal machine")
}

// TestSettingsAndPeople covers PATCH settings (stored and fed to the relay) and the active-only people search.
func TestSettingsAndPeople(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("PATCH", "/api/v1/machines/"+gpu.String()+"/settings", "owner", map[string]any{"autoUpdate": false})
	f.expect(r, http.StatusOK, "patch settings")
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM feed_items WHERE kind = 'machine_settings' AND machine_id = $1", gpu).Scan(&n); err != nil || n != 1 {
		t.Fatalf("machine_settings feed items = %d, err %v", n, err)
	}
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT auto_update FROM machines WHERE id = $1", gpu).Scan(new(bool)); err != nil {
		t.Fatal(err)
	}

	p := f.call("GET", "/api/v1/people?q=grant", "owner", nil)
	f.expect(p, http.StatusOK, "people search")
	var hits struct {
		Items []struct {
			Username string `json:"username"`
		} `json:"items"`
	}
	mustJSON(t, p.body, &hits)
	if len(hits.Items) != 1 || hits.Items[0].Username != "grantee" {
		t.Fatalf("people search: %s", p.body)
	}
	disabled := f.call("GET", "/api/v1/people?q=disabled", "owner", nil)
	f.expect(disabled, http.StatusOK, "people search disabled")
	if err := json.Unmarshal(disabled.body, &hits); err != nil || len(hits.Items) != 0 {
		t.Fatalf("disabled user must not be found: %s", disabled.body)
	}
}

// TestMountPreferenceReachesAccessView: a person's mount preference shows as enabled=false in their AccessView.
func TestMountPreferenceReachesAccessView(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	r := f.call("PUT", "/api/v1/me/mounts/"+gpu.String()+"/jupyter", "owner", map[string]any{"enabled": false})
	f.expect(r, http.StatusOK, "unmount jupyter")
	r = f.call("PUT", "/api/v1/me/mounts/"+gpu.String()+"/nosuch", "owner", map[string]any{"enabled": false})
	f.expect(r, http.StatusNotFound, "unknown service")
	var entries []byte
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT entries FROM access_view_state WHERE owner_user_id = $1", f.users["owner"].id).Scan(&entries); err != nil {
		t.Fatal(err)
	}
	var view []struct {
		MachineID string `json:"machineId"`
		Services  []struct {
			Name    string `json:"name"`
			Enabled bool   `json:"enabled"`
		} `json:"services"`
	}
	mustJSON(t, entries, &view)
	found := false
	for _, e := range view {
		for _, s := range e.Services {
			if e.MachineID == gpu.String() && s.Name == "jupyter" {
				found = true
				if s.Enabled {
					t.Fatalf("jupyter still enabled in AccessView: %s", entries)
				}
			}
		}
	}
	if !found {
		t.Fatalf("jupyter missing from AccessView: %s", entries)
	}
}

// TestCancelQueuedCommand: a queued command on an offline machine can be canceled once.
func TestCancelQueuedCommand(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	c := f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands", "owner", map[string]any{"kind": "restart"})
	f.expect(c, http.StatusAccepted, "queue restart")
	var cmd struct {
		ID string `json:"id"`
	}
	mustJSON(t, c.body, &cmd)
	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands/"+cmd.ID+"/cancel", "owner", nil)
	f.expect(r, http.StatusOK, "cancel")
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/commands/"+cmd.ID+"/cancel", "owner", nil)
	f.expect(r, http.StatusConflict, "cancel twice")
}

// TestAccountRemovalForwardedOnceAndReplayRejected: a signed removal is accepted, queued for the daemon
// as an account_removal feed item, and a replay of the same document is refused.
func TestAccountRemovalForwardedOnceAndReplayRejected(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	doc := policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: "6e0b9d2a-4c1f-4e8b-9a7d-3f5c2b1e0d99", MachineID: gpu.String(),
		Accounts: []policy.AccountRemoved{{Username: "alice", RemoveHome: true}}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
	env := f.signEd(f.users["owner"], doc)
	r := f.call("POST", "/api/v1/machines/"+gpu.String()+"/account-removals", "owner", env)
	f.expect(r, http.StatusAccepted, "account removal")
	var n int
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT count(*) FROM feed_items WHERE kind = 'account_removal' AND machine_id = $1", gpu).Scan(&n); err != nil || n != 1 {
		t.Fatalf("account_removal feed items = %d, err %v", n, err)
	}
	r = f.call("POST", "/api/v1/machines/"+gpu.String()+"/account-removals", "owner", env)
	expectProblem(t, r, http.StatusConflict, "removal_replayed")
}

// TestChainResetNeedsRecentSignIn: a reset without a recent auth_time is refused; with one, the new root
// becomes the live chain and the old keys are revoked.
func TestChainResetNeedsRecentSignIn(t *testing.T) {
	f := newFixture(t)
	root := newRootEnvelope(t, f, "owner")
	// A token without auth_time is not a recent sign-in, so the reset must be refused.
	stale := func(m map[string]any) { delete(m, "auth_time") }
	r := f.callWith("POST", "/api/v1/device-keys/reset", "", map[string]any{"root": root},
		map[string]string{"Authorization": "Bearer " + f.token("owner", stale)})
	expectProblem(t, r, http.StatusForbidden, "recent_verification_required")

	fresh := func(m map[string]any) { m["auth_time"] = time.Now().Unix() }
	r = f.callWith("POST", "/api/v1/device-keys/reset", "", map[string]any{"root": root},
		map[string]string{"Authorization": "Bearer " + f.token("owner", fresh)})
	f.expect(r, http.StatusCreated, "reset")
	list := f.call("GET", "/api/v1/device-keys", "owner", nil)
	f.expect(list, http.StatusOK, "device keys after reset")
	var keys struct {
		Items []struct {
			ChainSeq int     `json:"chainSeq"`
			Revoked  *string `json:"revokedAt"`
		} `json:"items"`
	}
	mustJSON(t, list.body, &keys)
	if len(keys.Items) != 1 || keys.Items[0].ChainSeq != 0 || keys.Items[0].Revoked != nil {
		t.Fatalf("live chain after reset: %s", list.body)
	}
}

// newRootEnvelope signs a CLI root link with a fresh Ed25519 key that is not the user's current key.
func newRootEnvelope(t *testing.T, f *fixture, name string) policy.Envelope {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: f.users[name].id.String(), ChainSeq: 0, PrevHash: "",
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(pub), Type: "ed25519", PublicKey: policy.EncodeBase64URL(pub), Label: "new laptop"},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "new laptop",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}
