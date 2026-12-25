package internalfeed

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

func TestMeshNeighborProjection(t *testing.T) {
	st := storetest.Open(t)
	q, ctx := st.Queries(), t.Context()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	role := uuid.New()
	type site struct {
		m       db.Machine
		address string
		b       docs.Enrollment
		root    string
		signer  string // the root when empty
		version int64
		head    string
	}
	seed := func(name string) *site {
		t.Helper()
		id := storetest.SeedMachine(t, st, name)
		m, err := q.GetMachine(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		// The documents below still name an address this machine no longer holds.
		lease, err := ipam.Ensure(ctx, q, id)
		if err != nil {
			t.Fatal(err)
		}
		key := append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32}, m.PublicKey...)
		exec("INSERT INTO directory_users(id,username,status,role_ids) VALUES($1,$2,'ACTIVE',ARRAY[$3::uuid])", m.OwnerUserID, name, role)
		exec("INSERT INTO user_device_keys(user_id,kind,public_key,label,chain_seq) VALUES ($1,'PASSKEY',$2,'root',0)", m.OwnerUserID, key)
		exec("INSERT INTO machine_policy_versions(machine_id,version,head_hash,signer_key_id,uploaded_by_user_id,envelope,issued_at) VALUES ($1,1,'head',$2,$3,'genesis',now())", id, policy.KeyIDFor(key), m.OwnerUserID)
		return &site{m: m, address: lease.IPv4.String(), root: policy.KeyIDFor(key), b: docs.Enrollment{Owner: m.OwnerUserID.String(), Name: name, Kind: "PERSONAL", LeasedAddress: netip.MustParseAddr("10.77.1.0"), KeyID: policy.KeyIDFor(m.PublicKey)}}
	}
	a, b := seed("source"), seed("target")
	// Seed accepted policy records. Cryptographic acceptance is covered by
	// API tests. This test exercises the SQL projection and disclosure boundary.
	put := func(s *site, grants ...docs.Grant) {
		t.Helper()
		s.version++
		doc := docs.Policy{Type: docs.PolicyType, Machine: s.m.ID.String(), Enrollment: &s.b, Version: uint64(s.version), PrevHash: s.head, Salt: policy.HashBase64URL(s.m.ID[:]), Grants: append([]docs.Grant{}, grants...)}
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sig := policy.Signature{Type: policy.KeyTypeWebAuthn, KeyID: s.root}
		if s.signer != "" {
			sig = policy.Signature{Type: policy.KeyTypeEd25519, KeyID: s.signer}
		}
		env := policy.NewEnvelope(payload, sig)
		env.Chains = []policy.ChainProof{{Links: []policy.Envelope{{Payload: "private-chain"}}}}
		raw, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		s.head = policy.HashBase64URL(payload)
		if err = q.InsertMeshPolicy(ctx, db.InsertMeshPolicyParams{MachineID: s.m.ID, Version: s.version, HeadHash: s.head, Envelope: raw, UploadedByUserID: s.m.OwnerUserID}); err != nil {
			t.Fatal(err)
		}
		for _, g := range grants {
			if g.Grantee.Type == "gateway" || g.Grantee.Type == "web-terminal" || g.Grantee.Type == "group" {
				continue
			}
			row := db.ProjectMeshGrantParams{MachineID: s.m.ID, Version: s.version, GrantID: uuid.MustParse(g.ID)}
			principal := uuid.NullUUID{UUID: uuid.MustParse(g.Grantee.ID), Valid: true}
			if g.Grantee.Type == "role" {
				row.GranteeRoleID = principal
			} else {
				row.GranteeUserID = principal
			}
			if n, err := q.ProjectMeshGrant(ctx, row); err != nil || n != 1 {
				t.Fatalf("project grant: %v", err)
			}
		}
	}
	var links atomic.Int32 // links expected for a signer that is not the root
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == meshsigner.GroupApprovalPath {
			testGroupReceipt(w, r)
			return
		}
		if r.URL.Path == meshsigner.EdgePath {
			issueTestEdge(w, r)
			return
		}
		var in struct {
			UserID, RootKeyID, KeyID string
			Links                    []policy.Envelope
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Links == nil || (len(in.Links) != 0 || in.KeyID != in.RootKeyID) && len(in.Links) != int(links.Load()) {
			t.Error("root disclosed a chain")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now().UTC().Truncate(time.Second)
		body, _ := jcs.Marshal(map[string]string{"type": "hsulab.mesh-signer/1", "userId": in.UserID, "rootKeyId": in.RootKeyID, "keyId": in.KeyID, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339)})
		_ = json.NewEncoder(w).Encode(meshsigner.Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	client := meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))
	get := func(s *site) *controlv1.MeshNeighbor {
		t.Helper()
		discovery, err := meshNeighbors(ctx, q, client, s.m.ID)
		view := discovery.neighbors
		if err != nil || len(view) > 1 {
			t.Fatalf("unexpected neighbor view: %v", err)
		}
		if len(view) == 0 {
			return nil
		}
		n := view[0]
		for _, secret := range []string{"private-chain", "grants", "salt", "sshAccounts", "private-account", "links"} {
			if bytes.Contains(n.CardProof, []byte(secret)) || bytes.Contains(n.SignerProof, []byte(secret)) {
				t.Fatal("private data in neighbor")
			}
		}
		if len(n.SignerProof) == 0 || policy.KeyIDFor(n.SignerPublicKey) != n.RootKeyId {
			t.Fatal("incomplete signer binding")
		}
		return n
	}
	user := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "user", ID: a.b.Owner, ChainRootKeyID: a.root}, docs.Ports{All: true}, time.Now())
	user.DeviceKey = a.b.KeyID
	user.SSHAccounts = []string{"private-account"}
	put(b, user)
	if get(a) != nil {
		t.Fatal("unsigned source")
	}
	put(a)
	x, y := get(a), get(b)
	if x == nil || y == nil || !x.Dial || y.Dial || x.Reciprocal || y.Reciprocal || x.GrantId != user.ID || x.GrantId != y.GrantId || !bytes.Equal(x.PublicKey, b.m.PublicKey) {
		t.Fatal("missing one-way grant")
	}
	if x.Address != b.address || y.Address != a.address {
		t.Fatal("a past address in the signed card hid or replaced the current lease")
	}
	user.DeviceKey = b.b.KeyID
	put(b, user)
	if get(a) != nil || get(b) != nil {
		t.Fatal("wrong source device")
	}
	group := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "role", ID: role.String()}, docs.Ports{All: true}, time.Now())
	put(a, group)
	if n := get(b); n == nil || !n.Dial || n.Reciprocal || n.GrantId != group.ID {
		t.Fatal("role not matched")
	}
	user.DeviceKey = a.b.KeyID
	put(b, user)
	x, y = get(a), get(b)
	if x == nil || y == nil || x.Dial == y.Dial || !x.Reciprocal || !y.Reciprocal || x.GrantId != y.GrantId {
		t.Fatal("asymmetric grant selection")
	}
	put(b)
	exec("UPDATE directory_users SET role_ids='{}' WHERE id=$1", b.m.OwnerUserID)
	if get(a) != nil || get(b) != nil {
		t.Fatal("removed grant or former role retained")
	}
	t.Run("edge view", func(t *testing.T) {
		h := WithMeshSigner(st, nil, client)
		view := func(kind string) []*controlv1.MeshNeighbor {
			t.Helper()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, testEdgeQuery(kind), nil))
			var v controlv1.MeshView
			raw := w.Body.Bytes()
			if w.Code != http.StatusOK || proto.Unmarshal(raw, &v) != nil || len(v.Machines) != 0 || len(v.Edges) != 0 {
				t.Fatalf("unexpected %s response, status %d", kind, w.Code)
			}
			for _, secret := range []string{"private-account", "private-chain", "grants", "sshAccounts", "salt"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatal("private edge disclosure")
				}
			}
			return v.Neighbors
		}
		gw := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "gateway"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 8080, To: 8080}}}, time.Now())
		term := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "web-terminal"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}, time.Now())
		term.SSHAccounts = []string{"private-account"}
		put(b, gw, term)
		exec("INSERT INTO machine_services(machine_id,name,protocol,port,public_route) VALUES ($1,'jupyter','HTTP',8080,true)", b.m.ID)
		if len(view("gateway")) != 0 {
			t.Fatal("published service without route")
		}
		rid := storetest.SeedRoute(t, st, b.m.ID, nil)
		if ns := view("gateway"); len(ns) != 1 || !ns[0].Dial || ns[0].MachineId != b.m.ID.String() || ns[0].GrantId != gw.ID || len(ns[0].Routes) != 1 || ns[0].Routes[0].RouteId != rid.String() {
			t.Fatal("missing gateway route")
		}
		if ns := view("web-terminal"); len(ns) != 1 || !ns[0].Dial || ns[0].MachineId != b.m.ID.String() || ns[0].GrantId != term.ID || len(ns[0].Routes) != 0 {
			t.Fatal("invalid terminal scope")
		}
		exec("UPDATE machine_services SET public_route=false WHERE machine_id=$1", b.m.ID)
		if len(view("gateway")) != 0 {
			t.Fatal("retained unpublished service")
		}
		put(b)
		if len(view("web-terminal")) != 0 {
			t.Fatal("retained removed terminal")
		}
	})
	t.Run("private group", func(t *testing.T) {
		row := testMeshGroup(t, a.m.ID, b.m.ID)
		if err := q.InsertMeshGroup(ctx, db.InsertMeshGroupParams{GroupID: row.GroupID, Version: row.Version, Document: row.Document, HeadHash: row.HeadHash, UploadedByUserID: a.m.OwnerUserID}); err != nil {
			t.Fatal(err)
		}
		if n, err := q.InsertMeshGroupMembers(ctx, db.InsertMeshGroupMembersParams{GroupID: row.GroupID, Version: row.Version, MachineIds: []uuid.UUID{a.m.ID, b.m.ID}}); err != nil || n != 2 {
			t.Fatalf("inserted %d members: %v", n, err)
		}
		h := WithMeshSigner(st, nil, client)
		check := func(want int) {
			t.Helper()
			for _, id := range []uuid.UUID{a.m.ID, b.m.ID} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/internal/mesh-view?machine="+id.String(), nil))
				var v controlv1.MeshView
				if w.Code != http.StatusOK || proto.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Machines) != 1 || len(v.Groups) != 0 || len(v.GroupPairs) != want || len(v.Neighbors) != want {
					t.Fatalf("unexpected group view, status %d, pairs %d, neighbors %d", w.Code, len(v.GroupPairs), len(v.Neighbors))
				}
			}
		}
		g := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "group", ID: row.GroupID.String()}, docs.Ports{All: true}, time.Now())
		put(a, g)
		check(0)
		g.ID = uuid.NewString()
		put(b, g)
		check(1)
		if err := q.ClearMeshGroupMembers(ctx, row.GroupID); err != nil {
			t.Fatal(err)
		}
		check(0)
	})
	t.Run("revoked root", func(t *testing.T) {
		cli, node := []byte("a CLI key of the same owner 32 by"), []byte("a machine the root enrolled 32 by")
		link := func(seq int, pub []byte, kind string) []byte {
			t.Helper()
			raw, err := jcs.Marshal(policy.DeviceLink{Type: policy.TypeDeviceLink, Kind: kind, UserID: b.b.Owner, ChainSeq: uint64(seq), NewKey: policy.SignerRef{KeyID: policy.KeyIDFor(pub)}})
			if err != nil {
				t.Fatal(err)
			}
			env := policy.NewEnvelope(raw)
			if seq > 0 {
				env.Signatures = []policy.Signature{{Type: policy.KeyTypeWebAuthn, KeyID: b.root}}
			}
			stored, err := env.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			return stored
		}
		keys, err := q.ListDeviceKeysForUser(ctx, b.m.OwnerUserID)
		if err != nil || len(keys) != 1 {
			t.Fatal("chain fixture", err)
		}
		exec("UPDATE user_device_keys SET link_envelope=$2 WHERE id=$1", keys[0].ID, link(0, keys[0].PublicKey, ""))
		exec("INSERT INTO user_device_keys(user_id,kind,public_key,label,chain_seq,link_envelope,signed_by_id,signature) VALUES ($1,'CLI',$2,'cli',1,$3,$4,'x')", b.m.OwnerUserID, cli, link(1, cli, ""), keys[0].ID)
		exec("INSERT INTO user_device_keys(user_id,kind,public_key,label,chain_seq,link_envelope,signed_by_id,signature) VALUES ($1,'MACHINE',$2,'node',2,$3,$4,'x')", b.m.OwnerUserID, node, link(2, node, policy.KindMachine), keys[0].ID)
		term := docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "web-terminal"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}, time.Now())
		term.SSHAccounts = []string{"private-account"}
		share := user
		share.ID = uuid.NewString()
		check := func(want bool, what string) {
			t.Helper()
			discovery, err := meshNeighbors(ctx, q, client, a.m.ID)
			if err != nil {
				t.Fatal(err)
			}
			edges, err := edgeNeighbors(ctx, q, client, "web-terminal")
			if err != nil {
				t.Fatal(err)
			}
			heads, err := NetworkHeads(ctx, q, []uuid.UUID{b.m.ID}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			head, mapped := heads[b.m.ID]
			if (len(discovery.neighbors) == 1) != want || (len(edges) == 1) != want || mapped != want {
				t.Fatalf("%s: neighbors %d, edges %d, on the map %v", what, len(discovery.neighbors), len(edges), mapped)
			}
			if want && (discovery.neighbors[0].RootKeyId != b.root || head.Root != b.root) {
				t.Fatalf("%s: the root no longer names the chain", what)
			}
		}
		put(a)
		put(b, share, term)
		check(true, "live root")
		exec("UPDATE user_device_keys SET revoked_at=now(),revoked_at_chain_seq=3 WHERE id=$1", keys[0].ID)
		links.Store(3) // The root approved the device, so its proof reaches the revocation.
		check(false, "newest rules by the revoked root")
		b.signer = policy.KeyIDFor(cli)
		put(b, share, term)
		check(true, "signed again by a live key")
		exec("UPDATE user_device_keys SET revoked_at=now(),revoked_at_chain_seq=3 WHERE user_id=$1 AND kind='CLI'", b.m.OwnerUserID)
		check(false, "newest rules by a revoked device")
	})
	exec("UPDATE directory_users SET role_ids=ARRAY[$1::uuid] WHERE id=$2", role, b.m.OwnerUserID)
	exec("UPDATE machines SET owner_user_id=$1 WHERE id=$2", uuid.New(), b.m.ID)
	if get(a) != nil || get(b) != nil {
		t.Fatal("transferred peer retained")
	}
}
