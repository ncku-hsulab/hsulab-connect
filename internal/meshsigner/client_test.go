package meshsigner

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// testChain is a stored chain: a Passkey root and device keys, each entry signed by the key named next to it.
func testChain(t *testing.T, user uuid.UUID, entries ...[2]string) []db.UserDeviceKey {
	t.Helper()
	rows := make([]db.UserDeviceKey, len(entries))
	for i, e := range entries {
		key, signer := e[0], e[1]
		link := policy.NewEnvelope([]byte(key))
		if signer != "" {
			link.Signatures = []policy.Signature{{Type: policy.KeyTypeEd25519, KeyID: policy.KeyIDFor([]byte(signer))}}
		}
		raw, err := link.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		rows[i] = db.UserDeviceKey{ID: uuid.New(), UserID: user, Kind: "CLI", PublicKey: []byte(key), ChainSeq: int32(i), LinkEnvelope: raw}
	}
	rows[0].Kind = "PASSKEY"
	return rows
}

func signedBy(key string) policy.Envelope {
	return policy.NewEnvelope([]byte("private policy"), policy.Signature{KeyID: policy.KeyIDFor([]byte(key)), Type: policy.KeyTypeEd25519})
}

func signerOf(t *testing.T, chain []db.UserDeviceKey, key string) Signer {
	t.Helper()
	s, err := SignerOf(chain, signedBy(key))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Portal gets the shortest prefix that reaches the revocations it checks, whatever else happened to the chain, and
// nothing for a root that signs itself. A signer that is revoked, a machine or a stranger is not asked about.
func TestSignerOf(t *testing.T) {
	chain := testChain(t, uuid.New(), [2]string{"root", ""}, [2]string{"laptop", "root"}, [2]string{"phone", "laptop"},
		[2]string{"unrelated", "root"}, [2]string{"node", "root"}, [2]string{"later", "unrelated"})
	chain[4].Kind = "MACHINE"
	revoke := func(i, at int) {
		chain[i].RevokedAt.Valid = true
		chain[i].RevokedAtChainSeq = pgtype.Int4{Int32: int32(at), Valid: true}
	}
	check := func(key string, want int) {
		t.Helper()
		s := signerOf(t, chain, key)
		if s.Links == nil || len(s.Links) != want || s.KeyID != policy.KeyIDFor([]byte(key)) || s.RootKeyID != policy.KeyIDFor([]byte("root")) {
			t.Fatalf("%s: %d links, want %d", key, len(s.Links), want)
		}
	}
	check("root", 0)
	check("laptop", 2)
	check("phone", 3)
	revoke(3, 6) // It signed nothing that the phone needs.
	check("root", 0)
	check("phone", 3)
	revoke(1, 5) // It approved the phone.
	check("phone", 5)
	revoke(0, 6) // The root is only the name of the chain.
	check("phone", 6)
	for _, key := range []string{"root", "laptop", "node", "stranger"} {
		if _, err := SignerOf(chain, signedBy(key)); !errors.Is(err, ErrNotSigner) {
			t.Fatalf("%s may not sign: %v", key, err)
		}
	}
	two := signedBy("phone")
	two.Signatures = append(two.Signatures, two.Signatures[0])
	if _, err := SignerOf(chain, two); !errors.Is(err, ErrNotSigner) {
		t.Fatal("two signatures:", err)
	}
	// Portal binds a chain to its member by a Passkey root, so a chain rooted in a computer proves nobody.
	chain[0].Kind = "CLI"
	if _, err := SignerOf(chain, signedBy("phone")); !errors.Is(err, ErrNotSigner) {
		t.Fatal("a chain rooted in a computer:", err)
	}
}

func TestMeshSignerProof(t *testing.T) {
	user := uuid.New()
	chain := testChain(t, user, [2]string{"root", ""}, [2]string{"device", "root"}, [2]string{"private suffix", "root"})
	root, key := policy.KeyIDFor([]byte("root")), policy.KeyIDFor([]byte("device"))
	device := signerOf(t, chain, "device")
	var calls atomic.Int32
	start := time.Now().UTC().Truncate(time.Second)
	var clock atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(clock.Load())) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		var in Signer
		if r.URL.Path != Path || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test" || json.NewDecoder(r.Body).Decode(&in) != nil || in.UserID != user.String() || in.RootKeyID != root {
			t.Error("invalid Portal request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if in.KeyID == key {
			if len(in.Links) != 2 || in.Links[0].Payload != device.Links[0].Payload || in.Links[1].Payload != device.Links[1].Payload {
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
			p, err := c.Proof(t.Context(), device)
			if err != nil || p.Kid == "" || p.matches(subject{user.String(), root, root}, now()) || p.matches(subject{user.String(), root, key}, now().Add(10*time.Minute)) {
				t.Error("proof not bound to signer and lifetime")
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("refresh not coalesced")
	}
	device = signerOf(t, chain, "root")
	if _, err := c.Proof(t.Context(), device); err != nil || calls.Load() != 2 {
		t.Fatal("missing root request")
	}
	clock.Store(int64(6 * time.Minute))
	if _, err := c.Proof(t.Context(), device); err == nil {
		t.Fatal("stale proof on rate limit")
	}
	clock.Add(int64(30 * time.Second))
	if _, err := c.Proof(t.Context(), device); err == nil || calls.Load() != 3 {
		t.Fatal("retry storm")
	}
	clock.Add(int64(16 * time.Second))
	if _, err := c.Proof(t.Context(), device); err != nil || calls.Load() != 4 {
		t.Fatal("did not recover")
	}
}

// A refusal answers for the links that were sent only. The same links are asked about once.
func TestMeshSignerLongerProof(t *testing.T) {
	chain := testChain(t, uuid.New(), [2]string{"root", ""}, [2]string{"laptop", "root"}, [2]string{"phone", "laptop"}, [2]string{"later", "root"})
	var sent []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in Signer
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			t.Error("invalid Portal request")
		}
		sent = append(sent, len(in.Links))
		if len(in.Links) == 3 { // It ends before the revocation that Portal already has.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		body, _ := jcs.Marshal(map[string]string{"type": "hsulab.mesh-signer/1", "userId": in.UserID, "rootKeyId": in.RootKeyID, "keyId": in.KeyID, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339)})
		_ = json.NewEncoder(w).Encode(Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	if _, err := c.Proof(t.Context(), signerOf(t, chain, "phone")); err == nil {
		t.Fatal("refused proof accepted")
	}
	chain[1].RevokedAt.Valid = true
	chain[1].RevokedAtChainSeq = pgtype.Int4{Int32: 4, Valid: true}
	for range 2 {
		if _, err := c.Proof(t.Context(), signerOf(t, chain, "phone")); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(sent, []int{3, 4}) {
		t.Fatalf("links sent %v", sent)
	}
}
