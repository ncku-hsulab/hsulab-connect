package meshsigner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

func TestMeshSignerProof(t *testing.T) {
	root := policy.KeyIDFor([]byte("root"))
	pin := policy.SignerChain{UserID: uuid.NewString(), RootKeyID: root}
	key := policy.KeyIDFor([]byte("device"))
	link := func(id string, seq uint64) policy.Envelope {
		raw, err := jcs.Marshal(policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: pin.UserID, ChainSeq: seq, NewKey: policy.SignerRef{KeyID: id}})
		if err != nil {
			t.Fatal(err)
		}
		return policy.NewEnvelope(raw)
	}
	links := []policy.Envelope{link(root, 0), link(key, 1), link("private suffix", 2)}
	links[1].Chains = []policy.ChainProof{{Links: links[2:]}}
	env := policy.NewEnvelope([]byte("private policy"), policy.Signature{KeyID: key, Type: policy.KeyTypeEd25519})
	env.Chains = []policy.ChainProof{{Links: links}}
	var calls atomic.Int32
	start := time.Now().UTC().Truncate(time.Second)
	var clock atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(clock.Load())) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		var in request
		if r.URL.Path != Path || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test" || json.NewDecoder(r.Body).Decode(&in) != nil || in.UserID != pin.UserID || in.RootKeyID != root {
			t.Error("invalid Portal request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if in.KeyID == key {
			if len(in.Links) != 2 || in.Links[0].Payload != links[0].Payload || in.Links[1].Payload != links[1].Payload || len(in.Links[1].Chains) != 0 {
				t.Error("unexpected device disclosure")
			}
		} else if in.KeyID != root || in.Links == nil || len(in.Links) != 0 {
			t.Error("expected empty root array")
		}
		if n == 3 {
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		when := now()
		body, _ := jcs.Marshal(map[string]string{"type": "hsulab.mesh-signer/1", "userId": in.UserID, "rootKeyId": in.RootKeyID, "keyId": in.KeyID, "issuedAt": when.Format(time.RFC3339), "expiresAt": when.Add(10 * time.Minute).Format(time.RFC3339)})
		_ = json.NewEncoder(w).Encode(Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	c.now = now
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			p, err := c.Proof(t.Context(), pin, env, nil)
			if err != nil || p.Kid == "" || p.matches(subject{pin.UserID, root, root}, now()) || p.matches(subject{pin.UserID, root, key}, now().Add(10*time.Minute)) {
				t.Error("proof not bound to signer and lifetime")
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("refresh not coalesced")
	}
	env.Signatures = []policy.Signature{{Type: policy.KeyTypeWebAuthn, KeyID: root}}
	if _, err := c.Proof(t.Context(), pin, env, nil); err != nil || calls.Load() != 2 {
		t.Fatal("missing root request")
	}
	clock.Store(int64(6 * time.Minute))
	if _, err := c.Proof(t.Context(), pin, env, nil); err == nil {
		t.Fatal("stale proof on rate limit")
	}
	clock.Add(int64(30 * time.Second))
	if _, err := c.Proof(t.Context(), pin, env, nil); err == nil || calls.Load() != 3 {
		t.Fatal("retry storm")
	}
	clock.Add(int64(16 * time.Second))
	if _, err := c.Proof(t.Context(), pin, env, nil); err != nil || calls.Load() != 4 {
		t.Fatal("did not recover")
	}
}

// With a revoked key in the chain the whole current chain goes to Portal, and a longer chain is a new question.
func TestMeshSignerFullChain(t *testing.T) {
	root, key := policy.KeyIDFor([]byte("root")), policy.KeyIDFor([]byte("device"))
	pin := policy.SignerChain{UserID: uuid.NewString(), RootKeyID: root}
	var chain []policy.Envelope
	for i, id := range []string{root, key, policy.KeyIDFor([]byte("later")), policy.KeyIDFor([]byte("newest"))} {
		raw, err := jcs.Marshal(policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: pin.UserID, ChainSeq: uint64(i), NewKey: policy.SignerRef{KeyID: id}})
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, policy.NewEnvelope(raw))
	}
	env := policy.NewEnvelope([]byte("policy"), policy.Signature{KeyID: key, Type: policy.KeyTypeEd25519})
	env.Chains = []policy.ChainProof{{Links: chain[:2]}}
	var sent []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in request
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.KeyID != key && in.KeyID != root {
			t.Error("invalid Portal request")
		}
		sent = append(sent, len(in.Links))
		if len(in.Links) == 2 { // The short proof ends before the revocation.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		body, _ := jcs.Marshal(map[string]string{"type": "hsulab.mesh-signer/1", "userId": in.UserID, "rootKeyId": in.RootKeyID, "keyId": in.KeyID, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339)})
		_ = json.NewEncoder(w).Encode(Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	if _, err := c.Proof(t.Context(), pin, env, nil); err == nil {
		t.Fatal("refused proof accepted")
	}
	// The refusal of the short proof must not answer for the full chain. The same chain is asked once.
	for _, links := range [][]policy.Envelope{chain[:3], chain[:3], chain} {
		if _, err := c.Proof(t.Context(), pin, env, links); err != nil {
			t.Fatal(err)
		}
	}
	env.Signatures[0] = policy.Signature{KeyID: root, Type: policy.KeyTypeWebAuthn}
	if _, err := c.Proof(t.Context(), pin, env, chain); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sent, []int{2, 3, 4, 4}) {
		t.Fatalf("links sent %v", sent)
	}
	env.Signatures[0].KeyID = policy.KeyIDFor([]byte("stranger"))
	if _, err := c.Proof(t.Context(), pin, env, chain); err == nil || len(sent) != 4 {
		t.Fatal("asked about a signer outside the chain")
	}
}
