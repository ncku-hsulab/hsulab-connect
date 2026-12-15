package relay

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// Pin both test leaves. The real relay feed client uses its configured PEM
// files. Neither direction disables certificate or hostname verification.
func meshFeedTLS(t *testing.T, st *store.Store) (*httptest.Server, func(*Config)) {
	t.Helper()
	return scopedFeedTLS(t, internalfeed.Handler(st, slog.New(slog.DiscardHandler)))
}

func scopedFeedTLS(t *testing.T, handler http.Handler) (*httptest.Server, func(*Config)) {
	t.Helper()
	client := newClientIdentity(t, 0x71, nil)
	roots := x509.NewCertPool()
	roots.AddCert(client.cert.Leaf)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca, cert, key := filepath.Join(dir, "feed-ca.pem"), filepath.Join(dir, "feed.pem"), filepath.Join(dir, "feed-key.pem")
	raw, err := x509.MarshalPKCS8PrivateKey(client.key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, ca, "CERTIFICATE", srv.Certificate().Raw)
	writePEM(t, cert, "CERTIFICATE", client.cert.Leaf.Raw)
	writePEM(t, key, "PRIVATE KEY", raw)
	return srv, func(c *Config) {
		c.InsecureInternal = false
		c.InternalCertFile, c.InternalKeyFile, c.InternalClientCAFile = c.CertFile, c.KeyFile, cert
		c.FeedURL, c.FeedCAFile, c.FeedCertFile, c.FeedKeyFile = srv.URL, ca, cert, key
	}
}

func TestMeshFeedMutualTLS(t *testing.T) {
	// The malformed scope is rejected by the actual handler before DB access.
	srv, configure := meshFeedTLS(t, nil)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/internal/mesh-view?machine=invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	// httptest's client already trusts the server but lacks the relay certificate.
	if resp, e := srv.Client().Do(req); e == nil {
		_ = resp.Body.Close()
		t.Fatal("internal feed admitted anonymous client")
	}
	var cfg Config
	configure(&cfg)
	client, err := internalHTTPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req.Clone(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("authenticated feed rejected")
	}
}

func TestMeshViewMTLSDelivery(t *testing.T) {
	st := storetest.Open(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	id := storetest.SeedMachine(t, st, "desktop")
	owner := uuid.MustParse(ownerA)
	pub := testKey(0x72).Public().(ed25519.PublicKey)
	machineKey := policy.KeyIDFor(pub)
	exec("UPDATE machines SET owner_user_id=$1, public_key=$2, key_fingerprint=encode(sha256($2),'hex') WHERE id=$3", owner, []byte(pub), id)
	signer := testKey(0x73)
	pin, err := policy.NewEd25519Key(signer.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO machine_policy_versions(machine_id,version,head_hash,signer_key_id,uploaded_by_user_id,envelope,issued_at)
		VALUES ($1,1,'head',$2,$3,'test-genesis',now())`, id, pin.ID, owner)
	exec("INSERT INTO mesh_leases(host_number, machine_id) VALUES (1800, $1)", id)
	enrollment := docs.Enrollment{KeyID: machineKey, Kind: "PERSONAL", Owner: ownerA, Name: "desktop"}
	publish := func(version uint64, prev string) string {
		t.Helper()
		raw, e := jcs.Marshal(docs.Policy{Type: docs.PolicyType, Machine: id.String(), Version: version, PrevHash: prev, Enrollment: &enrollment, Grants: []docs.Grant{}})
		if e != nil {
			t.Fatal(e)
		}
		sig, e := policy.SignEd25519(pin, signer, raw)
		if e != nil {
			t.Fatal(e)
		}
		body, e := policy.NewEnvelope(raw, sig).Canonical()
		if e != nil {
			t.Fatal(e)
		}
		hash := policy.HashBase64URL(raw)
		exec(`INSERT INTO mesh_policies(machine_id,version,head_hash,envelope,uploaded_by_user_id)
			VALUES ($1,$2,$3,$4,$5)`, id, version, hash, body, owner)
		return hash
	}
	first := publish(1, "")
	srv, configure := meshFeedTLS(t, st)
	// startRelayOn uses only srv.URL. All endpoints, including the snapshot,
	// invalidation feed and subsequent downloads, are the real internal mux.
	r := startRelayOn(t, &fakeFeed{srv: srv}, configure)
	waitMachineKnown(t, r, id.String(), machineKey)
	daemon := newClientIdentity(t, 0x72, r.pki.roots)
	hello := daemonHello(id.String(), []byte("mesh-feed-path01"), false)
	hello.Caps = []string{"mesh"}
	in, _ := openControl(t, daemon.dial(t, r, transport.KindQUIC), hello)
	initial := in.wait(4*time.Second, func(e *controlv1.Envelope) bool { return e.GetReplayComplete() != nil || e.GetMeshView() != nil })
	if initial.GetReplayComplete() == nil {
		t.Fatal("missing replay barrier before directory")
	}
	trust := docs.Trust{Machine: func(machine string, genesis []byte, k policy.PinnedKey) (identity.Authority, error) {
		if machine != id.String() || string(genesis) != "test-genesis" || k.ID != machineKey {
			return identity.Authority{}, errors.New("unexpected enrollment")
		}
		return identity.Authority{Keys: []policy.PinnedKey{pin}}, nil
	}}
	next := func() *controlv1.MeshView {
		t.Helper()
		v := in.wait(5*time.Second, func(e *controlv1.Envelope) bool { return e.GetMeshView() != nil }).GetMeshView()
		if v == nil {
			t.Fatal("missing mesh control frame")
		}
		return v
	}
	var previous map[string]docs.Head
	verify := func(version uint64, hash string) {
		t.Helper()
		view, e := docs.VerifyView(next(), id.String(), trust, previous)
		if e != nil {
			t.Fatal(e)
		}
		p := view.Machines[id.String()].Policy
		if len(view.Machines) != 1 || p.Head() != (docs.Head{Version: version, Hash: hash}) || p.Enrollment() != enrollment {
			t.Fatal("signed directory changed during delivery")
		}
		previous = view.Heads
	}
	verify(1, first)
	// The DB trigger must reach the existing carrier without a new Hello.
	verify(2, publish(2, first))
	exec("DELETE FROM mesh_policies WHERE machine_id=$1", id)
	if v := next(); len(v.GetMachines()) != 0 || len(v.GetGroups()) != 0 {
		t.Fatal("withdrawal retained entries")
	}
}
