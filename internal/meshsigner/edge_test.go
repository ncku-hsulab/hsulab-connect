package meshsigner

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

func TestMeshEdgeProof(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	var clock atomic.Int64
	now := func() time.Time { return start.Add(time.Duration(clock.Load())) }
	var calls atomic.Int32
	proof := func(kind, key string, life time.Duration) Proof {
		at := now()
		body, err := jcs.Marshal(map[string]string{
			"type": "hsulab.mesh-edge/1", "kind": kind, "publicKey": key,
			"issuedAt": at.Format(time.RFC3339), "expiresAt": at.Add(life).Format(time.RFC3339),
		})
		if err != nil {
			t.Error(err)
		}
		return Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, ed25519.SignatureSize))}
	}
	key := policy.HashBase64URL([]byte("edge-public-key"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var input map[string]string
		if r.Method != http.MethodPost || r.URL.Path != EdgePath || r.Header.Get("Authorization") != "Bearer test" ||
			json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 1 || input["kind"] == "" {
			t.Error("unexpected edge request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(proof(input["kind"], key, 10*time.Minute))
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	c.now = now
	if _, err := c.Edge(t.Context(), "other"); err == nil || calls.Load() != 0 {
		t.Fatal("unknown edge sent to Portal")
	}
	read := func(kind string) Proof {
		t.Helper()
		p, err := c.Edge(t.Context(), kind)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	gw := read("gateway")
	if terminal := read("web-terminal"); terminal == gw || calls.Load() != 2 {
		t.Fatal("edge proof reused across kinds")
	}
	clock.Store(int64(5*time.Minute - time.Second))
	if read("gateway") != gw || calls.Load() != 2 {
		t.Fatal("proof not reused")
	}
	clock.Store(int64(5 * time.Minute))
	if read("gateway") == gw || calls.Load() != 3 {
		t.Fatal("proof not refreshed")
	}
	expect := edgeRequest{Kind: "gateway"}
	for _, p := range []Proof{
		proof("web-terminal", key, 10*time.Minute),
		proof("gateway", key+"=", 10*time.Minute),
		proof("gateway", policy.EncodeBase64URL(make([]byte, 32)), 10*time.Minute),
		proof("gateway", policy.EncodeBase64URL(make([]byte, 31)), 10*time.Minute),
		proof("gateway", key, 11*time.Minute),
	} {
		if expect.accept(p, now()) {
			t.Fatal("invalid edge proof")
		}
	}
}
