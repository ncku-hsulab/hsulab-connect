package internalfeed_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestMeshOwnerScope(t *testing.T) {
	st := storetest.Open(t)
	h := internalfeed.Handler(st, nil)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	origin := storetest.SeedMachine(t, st, "origin")
	sibling := storetest.SeedMachine(t, st, "sibling")
	other := storetest.SeedMachine(t, st, "other")
	disabled := storetest.SeedMachine(t, st, "disabled")
	unsigned := storetest.SeedMachine(t, st, "unsigned")
	owner := uuid.New()
	exec("UPDATE machines SET owner_user_id=$1 WHERE id IN ($2,$3,$4,$5)", owner, origin, sibling, disabled, unsigned)
	exec("UPDATE machines SET disabled_at=now() WHERE id=$1", disabled)
	for i, id := range []uuid.UUID{origin, sibling, other, disabled, unsigned} {
		exec("INSERT INTO mesh_leases(host_number,machine_id) VALUES ($1,$2)", 300+i, id)
		exec(`INSERT INTO machine_policy_versions(machine_id,version,head_hash,signer_key_id,uploaded_by_user_id,envelope,issued_at)
		VALUES ($1,1,'head','sha256:'||repeat('0',64),$2,'genesis',now())`, id, owner)
		if id != unsigned {
			exec(`INSERT INTO mesh_policies(machine_id,version,head_hash,envelope,uploaded_by_user_id)
			VALUES ($1,2,'second','two',$2),($1,1,'first','one',$2)`, id, owner)
		}
	}
	read := func(id uuid.UUID) map[string]bool {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/mesh-view?machine="+id.String(), nil))
		view := &controlv1.MeshView{}
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || proto.Unmarshal(w.Body.Bytes(), view) != nil {
			t.Fatalf("invalid mesh response, status %d", w.Code)
		}
		got := map[string]bool{}
		for _, m := range view.GetMachines() {
			if got[m.GetMachineId()] || len(m.GetPublicKey()) != 32 || string(m.GetGenesisPolicy()) != "genesis" || len(m.GetPolicies()) != 2 || string(m.GetPolicies()[0]) != "one" || string(m.GetPolicies()[1]) != "two" {
				t.Fatal("invalid machine history")
			}
			if want := map[string]string{origin.String(): "10.77.1.44", sibling.String(): "10.77.1.45", other.String(): "10.77.1.46"}[m.GetMachineId()]; m.GetAddress() != want {
				t.Fatalf("address %q, want %q", m.GetAddress(), want)
			}
			got[m.GetMachineId()] = true
		}
		return got
	}
	if got := read(origin); len(got) != 2 || !got[origin.String()] || !got[sibling.String()] {
		t.Fatal("incorrect owner scope")
	}
	if len(read(unsigned)) != 0 || len(read(disabled)) != 0 {
		t.Fatal("unsigned or disabled origin received directory")
	}
	exec("UPDATE machines SET owner_user_id=(SELECT owner_user_id FROM machines WHERE id=$1) WHERE id=$2", other, sibling)
	if len(read(sibling)) != 0 || read(other)[sibling.String()] || read(origin)[sibling.String()] {
		t.Fatal("previous owner history exposed after handover")
	}
	exec("DELETE FROM mesh_policies WHERE machine_id=$1", origin)
	if len(read(origin)) != 0 {
		t.Fatal("withdrawn origin still received a view")
	}
}

// The owner's current chain replaces the stored proof, unless it does not fit.
func TestMeshViewKeepsStoredProof(t *testing.T) {
	st := storetest.Open(t)
	h := internalfeed.Handler(st, nil)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	id, owner, key := storetest.SeedMachine(t, st, "origin"), uuid.New(), []byte("signing key")
	rules := func(signer []byte, link policy.Envelope) string {
		t.Helper()
		env := policy.NewEnvelope([]byte("rules"), policy.Signature{Type: policy.KeyTypeEd25519, KeyID: policy.KeyIDFor(signer)})
		env.Chains = []policy.ChainProof{{Links: []policy.Envelope{link}}}
		raw, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	canonical := func(link policy.Envelope) []byte {
		t.Helper()
		raw, err := link.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	old, current := policy.NewEnvelope([]byte("stored")), policy.NewEnvelope([]byte("current"))
	exec("UPDATE machines SET owner_user_id=$1 WHERE id=$2", owner, id)
	exec("INSERT INTO mesh_leases(host_number,machine_id) VALUES (300,$1)", id)
	exec(`INSERT INTO machine_policy_versions(machine_id,version,head_hash,signer_key_id,uploaded_by_user_id,envelope,issued_at)
	VALUES ($1,1,'head','sha256:'||repeat('0',64),$2,'genesis',now())`, id, owner)
	exec("INSERT INTO mesh_policies(machine_id,version,head_hash,envelope,uploaded_by_user_id) VALUES ($1,1,'first',$3,$2),($1,2,'second',$3,$2)", id, owner, []byte(rules(key, old)))
	exec("INSERT INTO user_device_keys(user_id,kind,public_key,label,chain_seq,link_envelope) VALUES ($1,'CLI',$2,'root',0,$3)", owner, key, canonical(current))
	expect := func(want, what string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/mesh-view?machine="+id.String(), nil))
		view := &controlv1.MeshView{}
		if w.Code != http.StatusOK || proto.Unmarshal(w.Body.Bytes(), view) != nil || len(view.GetMachines()) != 1 {
			t.Fatalf("%s: status %d", what, w.Code)
		}
		got := view.GetMachines()[0].GetPolicies()
		if len(got) != 2 || string(got[1]) != want {
			t.Fatalf("%s: unexpected newest rules", what)
		}
		if string(got[0]) != rules(key, old) {
			t.Fatalf("%s: an older version changed", what)
		}
	}
	expect(rules(key, current), "current chain")
	exec("UPDATE user_device_keys SET link_envelope=$2 WHERE user_id=$1", owner, canonical(policy.NewEnvelope(make([]byte, 13<<20))))
	expect(rules(key, old), "chain larger than the frame")
	exec("UPDATE user_device_keys SET link_envelope=$2 WHERE user_id=$1", owner, canonical(current))
	exec(`INSERT INTO user_device_keys(user_id,kind,public_key,label,chain_seq,link_envelope,signed_by_id,signature)
	SELECT $1,'MACHINE',decode(lpad(to_hex(g),64,'0'),'hex'),'node',g,$2,(SELECT id FROM user_device_keys WHERE user_id=$1),'x' FROM generate_series(1,$3::int) g`,
		owner, canonical(current), policy.MaxChainLinks)
	expect(rules(key, old), "chain over the protocol limit")
}
