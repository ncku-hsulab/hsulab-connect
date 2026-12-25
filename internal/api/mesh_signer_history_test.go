package api_test

import (
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

// TestRevokedSignerHistory follows PROTOCOL.md 12.34 with real signatures. Revoking the key that signed a machine's
// newest rules closes that machine only, signing again with a live key brings it back, and a revoked chain root or a
// revoked key inside the chain stops nothing.
func TestRevokedSignerHistory(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	q := f.st.Queries()
	owner := f.users["owner"]
	root := policy.KeyIDFor(owner.pub)
	type draft struct {
		Payload       string              `json:"payload"`
		Chains        []policy.ChainProof `json:"chains"`
		SignerRevoked bool                `json:"signerRevoked"`
	}
	read := func(id uuid.UUID) draft {
		t.Helper()
		r := f.call(http.MethodGet, "/api/v1/machines/"+id.String()+"/policy/draft?format=mesh", "owner", nil)
		f.expect(r, http.StatusOK, "mesh draft")
		var d draft
		mustJSON(t, r.body, &d)
		return d
	}
	sign := func(id uuid.UUID, pub ed25519.PublicKey, priv ed25519.PrivateKey) response {
		t.Helper()
		d := read(id)
		raw, err := policy.DecodeBase64URL(d.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var doc docs.Policy
		mustJSON(t, raw, &doc)
		prepareMeshDraft(t, &doc)
		commitment, payload := meshSigningInput(t, doc)
		input, err := jcs.Marshal(commitment)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}, priv, input)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.NewEnvelope(payload, sig)
		env.Chains = d.Chains
		return f.call(http.MethodPost, "/api/v1/machines/"+id.String()+"/policy", "owner", env)
	}
	handler := internalfeed.Handler(f.st, slog.Default())
	view := func(id uuid.UUID) *controlv1.MeshView {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/internal/mesh-view?machine="+id.String(), nil))
		v := &controlv1.MeshView{}
		if w.Code != http.StatusOK || proto.Unmarshal(w.Body.Bytes(), v) != nil {
			t.Fatalf("mesh view: %d", w.Code)
		}
		return v
	}
	// verify reads the view as a daemon does, with every revocation of the chain applied.
	verify := func(v *controlv1.MeshView, local uuid.UUID) (docs.Snapshot, error) {
		t.Helper()
		rows, err := q.ListDeviceKeysForUser(ctx, owner.id)
		if err != nil {
			t.Fatal(err)
		}
		revoked := map[string]policy.RevokedKey{}
		for _, k := range rows {
			if !k.RevokedAt.Valid {
				continue
			}
			head, err := devicechain.HeadAtChainSeq(rows, k.RevokedAtChainSeq.Int32)
			if err != nil {
				t.Fatal(err)
			}
			revoked[policy.KeyIDFor(k.PublicKey)] = policy.RevokedKey{ChainSeq: uint64(k.RevokedAtChainSeq.Int32), HeadHash: head}
		}
		return docs.VerifyView(v, local.String(), docs.Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
			return identity.Authority{Chains: []policy.SignerChain{chainOf(owner)}, Revoked: revoked}, nil
		}}, nil)
	}
	hints := func() (n int) {
		t.Helper()
		if err := f.st.Pool().QueryRow(ctx, "SELECT count(*) FROM feed_items WHERE kind='access_view'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	connections := func(key uuid.UUID, query string) []string {
		t.Helper()
		r := f.call(http.MethodGet, "/api/v1/device-keys/"+key.String()+"/revoke-preview"+query, "owner", nil)
		f.expect(r, http.StatusOK, "preview")
		var out struct {
			Connections []struct {
				MachineID uuid.UUID `json:"machineId"`
				Name      string    `json:"name"`
			} `json:"connections"`
		}
		mustJSON(t, r.body, &out)
		if out.Connections == nil {
			t.Fatal("connections must be a list")
		}
		names := []string{}
		for _, c := range out.Connections {
			m, err := q.GetMachine(ctx, c.MachineID)
			if err != nil || m.Name != c.Name {
				t.Fatalf("connection %+v does not name its machine: %v", c, err)
			}
			names = append(names, c.Name)
		}
		return names
	}

	desk, gpu := f.enrollMachine("owner", "desk", "PERSONAL"), f.enrollCLI("owner", "gpu")
	rows, err := q.ListDeviceKeysForUser(ctx, owner.id)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := policy.DecodeEnvelope(rows[len(rows)-1].LinkEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := policy.DecodeBase64URL(entry.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var last struct {
		MachineLink json.RawMessage `json:"machineLink"`
	}
	mustJSON(t, bundle, &last)
	seq := uint64(len(rows))
	laptopID, laptop, laptopKey, laptopLink := linkDevice(t, f, owner, owner.pub, owner.priv, seq, last.MachineLink, "laptop-2")
	_, phone, phoneKey, _ := linkDevice(t, f, owner, laptop, laptopKey, seq+1, laptopLink, "phone")
	if read(desk).SignerRevoked {
		t.Fatal("unsigned rules have no revoked signer")
	}
	f.expect(sign(desk, laptop, laptopKey), http.StatusCreated, "desk by the laptop")
	f.expect(sign(desk, phone, phoneKey), http.StatusCreated, "desk by the phone")
	f.expect(sign(gpu, laptop, laptopKey), http.StatusCreated, "gpu by the laptop")
	if got := connections(laptopID, ""); !slices.Equal(got, []string{"gpu"}) {
		t.Fatalf("revoking the laptop closes %v, want only the machine whose newest rules it signed", got)
	}
	if got := connections(laptopID, "?alsoRemoveApproved=true"); !slices.Equal(got, []string{"desk", "gpu"}) {
		t.Fatalf("revoking the laptop and the devices it approved closes %v", got)
	}
	if got := connections(owner.dkID, ""); len(got) != 0 {
		t.Fatalf("the root signed no newest rules, got %v", got)
	}

	// The laptop approved the phone. The chain grows before the laptop is revoked, so the desk's stored proof stops short
	// of the revocation.
	f.enrollCLI("owner", "later")
	before := hints()
	revokeUnsigned(t, f.st, owner.id, policy.KeyIDFor(laptop), "directory")
	if hints() == before {
		t.Fatal("the relays were not told to read the views again")
	}
	stored, err := q.GetMeshHead(ctx, desk)
	if err != nil {
		t.Fatal(err)
	}
	served := view(desk)
	snapshot, err := verify(served, desk)
	if err != nil {
		t.Fatal("a revoked key in the history closed the machine:", err)
	}
	if snapshot.Machines[desk.String()].Policy.Head().Hash != stored.HeadHash || snapshot.Refused[gpu.String()] == nil {
		t.Fatal("want the desk unchanged and only the gpu refused")
	}
	for _, m := range served.Machines {
		if raw := m.Policies[len(m.Policies)-1]; m.MachineId == desk.String() {
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			if canonical, err := env.Canonical(); err != nil || string(canonical) != string(raw) {
				t.Fatal("served envelope is not canonical", err)
			}
			m.Policies[len(m.Policies)-1] = stored.Envelope
		}
	}
	if _, err := verify(served, desk); err == nil {
		t.Fatal("the stored proof should end before the revocation, or this test proves nothing")
	}
	if read(desk).SignerRevoked || !read(gpu).SignerRevoked {
		t.Fatal("only the gpu needs a new signature")
	}
	if got := sign(gpu, laptop, laptopKey); got.status != http.StatusUnprocessableEntity {
		t.Fatalf("a revoked key signed new rules: %d", got.status)
	}

	// The root is only the name of the chain. A live key still signs under it.
	revokeUnsigned(t, f.st, owner.id, root, "directory")
	f.expect(sign(gpu, phone, phoneKey), http.StatusCreated, "sign again under a revoked root")
	if read(gpu).SignerRevoked {
		t.Fatal("still revoked after signing again")
	}
	if snapshot, err = verify(view(gpu), gpu); err != nil || len(snapshot.Machines) != 2 || len(snapshot.Refused) != 0 {
		t.Fatalf("machines did not come back: %v %v", err, snapshot.Refused)
	}
}
