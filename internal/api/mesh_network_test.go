package api

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestNetworkPersonalSelectors(t *testing.T) {
	now := time.Now()
	owner, role, a, b, lab, empty := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	rows := []db.ListMachineSummariesRow{
		{ID: a, Kind: "PERSONAL", OwnerUserID: owner, OwnerUsername: "owner", Online: true},
		{ID: b, Kind: "PERSONAL", OwnerUserID: owner, OwnerUsername: "owner"},
		{ID: lab, Kind: "LAB", OwnerUserID: owner, OwnerUsername: "must-not-be-owner"},
		{ID: empty, Kind: "PERSONAL", OwnerUserID: uuid.New()},
	}
	roles := []db.DirectoryRole{{ID: role, Name: "researchers"}}
	grants := []docs.Grant{
		{ID: "via-user", Grantee: docs.Grantee{Type: "user", ID: owner.String(), ChainRootKeyID: "root-key"}, Ports: docs.Ports{All: true}, DeviceKey: "device-key-a", SSHAccounts: []string{"private-account"}},
		{ID: "via-role", Grantee: docs.Grantee{Type: "role", ID: role.String()}, Ports: docs.Ports{Ranges: []docs.Range{}}},
		{ID: "stale", Grantee: docs.Grantee{Type: "user", ID: owner.String(), ChainRootKeyID: "stale-root"}, Ports: docs.Ports{All: true}},
		{ID: "terminal", Grantee: docs.Grantee{Type: "web-terminal"}, Ports: docs.Ports{Ranges: []docs.Range{terminalPort}}, SSHAccounts: []string{"private-account"}},
	}
	heads := map[uuid.UUID]internalfeed.NetworkHead{
		a:   {DeviceKey: "device-key-a", Root: "root-key", Address: "10.77.1.10", Roles: []uuid.UUID{role}},
		b:   {DeviceKey: "device-key-b", Root: "root-key", Address: "10.77.1.11"},
		lab: {DeviceKey: "device-key-lab", Roles: []uuid.UUID{role}, Address: "10.77.1.12", Grants: grants},
	}
	out := projectNetwork(principal{UserID: owner}, networkInput{now: now, rows: rows, heads: heads, roles: roles})
	if len(out.Nodes) != 4 || len(out.Grants) != 3 || len(out.Selectors) != 3 {
		t.Fatal("unexpected graph")
	}
	if !out.Nodes[0].CanOpen || out.Nodes[2].CanOpen || out.Nodes[2].Owner != "" || out.Nodes[3].Address != nil {
		t.Fatal("changed access or invented owner/lease")
	}
	for _, s := range out.Selectors {
		id := a.String()
		if s.Type == "web-terminal" {
			id = s.Type
		}
		if !slices.Equal(s.Members, []string{id}) {
			t.Fatal("shared host, stale identity or wrong device included")
		}
	}
	bts, err := json.Marshal(out)
	if err != nil || !bytes.Contains(bts, []byte(`"ports":[]`)) || !bytes.Contains(bts, []byte(`"ports":"all"`)) {
		t.Fatal("port scopes lost", err)
	}
	for _, secret := range []string{"device-key", "private-account", "root-key", "stale-root", "must-not-be-owner", owner.String(), role.String()} {
		if bytes.Contains(bts, []byte(secret)) {
			t.Fatal("internal identifiers escaped projection")
		}
	}
}

func TestNetworkGroupOptIn(t *testing.T) {
	now := time.Now()
	group := docs.Group{GroupID: uuid.NewString(), Name: "compute", Signers: []string{"admin"}, Type: docs.GroupType, Version: 1}
	var rows []db.ListMachineSummariesRow
	heads := map[uuid.UUID]internalfeed.NetworkHead{}
	var legacy []db.MachineGrant
	for i := range 1004 {
		id := uuid.New()
		rows = append(rows, db.ListMachineSummariesRow{ID: id, Kind: "LAB"})
		if i != 1003 {
			group.Members = append(group.Members, id.String())
		}
		grantID := uuid.New()
		g := docs.Grant{ID: grantID.String(), Grantee: docs.Grantee{Type: "group", ID: group.GroupID}, Ports: docs.Ports{All: true}}
		if i == 1000 {
			legacy = append(legacy, db.MachineGrant{ID: grantID, MachineID: id, RevokedAt: pgTimestamp(now)})
		}
		if i == 1001 {
			legacy = append(legacy, db.MachineGrant{ID: grantID, MachineID: id, ExpiresAt: pgTimestamp(now.Add(-time.Hour))})
		}
		if i == 1002 {
			continue
		}
		heads[id] = internalfeed.NetworkHead{DeviceKey: strconv.Itoa(i), Grants: []docs.Grant{g}}
	}
	salts, err := docs.NewGroupSalts(group)
	if err != nil {
		t.Fatal(err)
	}
	c, err := docs.GroupCommitmentFor(group, salts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jcs.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(meshsigner.GroupDocument{Group: group, Salts: salts, Envelope: policy.Envelope{Payload: policy.EncodeBase64URL(raw)}})
	if err != nil {
		t.Fatal(err)
	}
	groups := []db.MeshGroup{{GroupID: uuid.MustParse(group.GroupID), Version: 1, Document: doc, HeadHash: policy.HashBase64URL(raw)}}
	out := projectNetwork(principal{}, networkInput{now: now, rows: rows, grants: legacy, heads: heads, groups: groups})
	if len(out.Grants) != 1000 || len(out.Selectors) != 1 || len(out.Selectors[0].Members) != 1000 {
		t.Fatalf("got %d grants, %d selectors", len(out.Grants), len(out.Selectors))
	}
	for i, g := range out.Grants {
		if g.To != rows[i].ID.String() || g.Selector != out.Selectors[0].ID || out.Selectors[0].Members[i] != g.To {
			t.Fatal("revoked, expired, unconfigured or nonmember node in graph")
		}
	}
	groups[0].HeadHash = "incorrect"
	if len(projectNetwork(principal{}, networkInput{now: now, rows: rows, grants: legacy, heads: heads, groups: groups}).Grants) > 0 {
		t.Fatal("unbound group accepted")
	}
}

// A person without a machine sees the shares made to them, and only those: an
// empty source that is not the caller's stays unpublished.
func TestNetworkCallerSources(t *testing.T) {
	now := time.Now()
	caller, stranger, owner := uuid.New(), uuid.New(), uuid.New()
	held, foreign := uuid.New(), uuid.New()
	target := uuid.New()
	pub, oldPub := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	root := policy.KeyIDFor(pub)
	keys := []db.UserDeviceKey{
		{UserID: caller, PublicKey: pub, Kind: "PASSKEY"},
		{UserID: caller, PublicKey: oldPub, Kind: "MACHINE", ChainSeq: 1, RevokedAt: pgTimestamp(now)},
	}
	port := func(n uint16) docs.Ports {
		return docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: n, To: n}}}
	}
	user := func(id uuid.UUID, root string) docs.Grantee {
		return docs.Grantee{Type: "user", ID: id.String(), ChainRootKeyID: root}
	}
	role := func(id uuid.UUID) docs.Grantee { return docs.Grantee{Type: "role", ID: id.String()} }
	in := networkInput{
		now: now, keys: keys,
		rows:  []db.ListMachineSummariesRow{{ID: target, Kind: "PERSONAL", OwnerUserID: owner, OwnerUsername: "owner"}},
		roles: []db.DirectoryRole{{ID: held, Name: "held-role"}, {ID: foreign, Name: "foreign-role"}},
		heads: map[uuid.UUID]internalfeed.NetworkHead{target: {DeviceKey: "device-key", Root: "owner-root", Address: "10.77.1.10", Grants: []docs.Grant{
			{ID: "to-caller", Grantee: user(caller, root), Ports: port(1001)},
			{ID: "to-role", Grantee: role(held), Ports: port(1002)},
			{ID: "to-earlier-chain", Grantee: user(caller, "earlier-root"), Ports: port(1003)},
			{ID: "to-revoked-device", Grantee: user(caller, root), DeviceKey: policy.KeyIDFor(oldPub), Ports: port(1004)},
			{ID: "to-stranger", Grantee: user(stranger, "stranger-root"), Ports: port(1005)},
			{ID: "to-foreign-role", Grantee: role(foreign), Ports: port(1006)},
			{ID: "to-someones-device", Grantee: role(held), DeviceKey: "unknown-device", Ports: port(1007)},
		}}},
	}
	ports := func(out *networkMap) []uint16 {
		var got []uint16
		for _, g := range out.Grants {
			got = append(got, g.Ports.Ranges[0].From)
		}
		return got
	}

	out := projectNetwork(principal{UserID: caller, Username: "caller", RoleIDs: []uuid.UUID{held}}, in)
	if !slices.Equal(ports(out), []uint16{1001, 1002}) || len(out.Selectors) != 2 {
		t.Fatalf("caller sees %v through %+v", ports(out), out.Selectors)
	}
	for i, label := range []string{"caller", "held-role"} {
		if s := out.Selectors[i]; !s.Mine || s.Label != label || s.Members == nil || len(s.Members) != 0 {
			t.Fatalf("selector %+v", s)
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"members":[],"mine":true`)) {
		t.Fatalf("wire shape: %s", raw)
	}
	for _, secret := range []string{caller.String(), stranger.String(), held.String(), "foreign-role", root, "root", "device"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("%q escaped projection: %s", secret, raw)
		}
	}

	// Anyone else, an administrator included, learns nothing of these shares.
	in.keys = nil
	for _, p := range []principal{{UserID: uuid.New(), Username: "other"}, {UserID: uuid.New(), Username: "admin", Admin: true}, {UserID: owner, Username: "owner"}} {
		if out := projectNetwork(p, in); len(out.Grants) != 0 || len(out.Selectors) != 0 {
			t.Fatalf("%s sees %+v", p.Username, out)
		}
	}
}

// A group is the caller's while it holds a machine of theirs. A lab machine is
// nobody's, and a machine that opted in to one target does not mark the others.
func TestNetworkCallerGroups(t *testing.T) {
	caller, group := uuid.New(), uuid.NewString()
	own, lab := uuid.New(), uuid.New()
	rows := []db.ListMachineSummariesRow{
		{ID: own, Kind: "PERSONAL", OwnerUserID: caller},
		{ID: lab, Kind: "LAB", OwnerUserID: caller},
	}
	in := func(member uuid.UUID) callerSources {
		return callerOf(principal{UserID: caller}, networkInput{rows: rows}, map[string]map[string]bool{group: {member.String(): true}})
	}
	k := sourceSet{principal: docs.Grantee{Type: "group", ID: group}}
	if !in(own).includes(k, nil) || in(lab).includes(k, []string{lab.String()}) {
		t.Fatal("wrong group owner")
	}
	k.reciprocal = "target"
	if in(own).includes(k, []string{lab.String()}) || !in(own).includes(k, []string{own.String()}) {
		t.Fatal("wrong reciprocal members")
	}
}
