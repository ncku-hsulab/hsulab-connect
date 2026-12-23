package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The network is visible to all members. Keep its allowlist independent of
// the machine detail response. No policy, key, login or LAN address is public.
type networkMap struct {
	Nodes     []networkMachine  `json:"nodes"`
	Selectors []networkSelector `json:"selectors"`
	Grants    []networkGrant    `json:"grants"`
}

type networkMachine struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`
	Owner   string  `json:"owner"`
	Address *string `json:"address"`
	Online  bool    `json:"online"`
	CanOpen bool    `json:"canOpen"`
}
type networkSelector struct {
	ID      string   `json:"id"`
	Type    string   `json:"type"`
	Label   string   `json:"label"`
	Members []string `json:"members"`
}
type networkGrant struct {
	To       string     `json:"to"`
	Selector string     `json:"selector"`
	Ports    docs.Ports `json:"ports"`
	SSH      bool       `json:"ssh"`
}

func (s *Server) getMeshNetwork(w http.ResponseWriter, r *http.Request, p principal) {
	w.Header().Set("Cache-Control", "no-store")
	network, err := s.readMeshNetwork(r.Context(), p)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, network)
}

// All selectors and their targets must reflect the same committed revision.
// Use a fixed set of batch reads independent of the number of machines.
func (s *Server) readMeshNetwork(ctx context.Context, p principal) (*networkMap, error) {
	tx, err := s.st.Pool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	now := s.now()
	rows, err := q.ListMachineSummaries(ctx, db.ListMachineSummariesParams{ListAll: true, UserID: p.UserID, RoleIds: p.RoleIDs, Now: pgTimestamp(now)})
	if err != nil {
		return nil, err
	}
	rows = slices.DeleteFunc(rows, func(row db.ListMachineSummariesRow) bool { return row.DisabledAt.Valid || row.PolicyVersion < 1 })
	ids := make([]uuid.UUID, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	grants, err := q.ListGrantsForMachines(ctx, ids)
	if err != nil {
		return nil, err
	}
	removed, err := removedAccountsByMachine(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	heads, err := internalfeed.NetworkHeads(ctx, q, ids, now)
	if err != nil {
		return nil, err
	}
	roles, err := q.ListDirectoryRoles(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := q.ListMeshGroups(ctx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return projectNetwork(p, networkInput{now: now, rows: rows, grants: grants, removed: removed, heads: heads, roles: roles, groups: groups}), nil
}

// The same source set can be referenced by many policies. A role or
// all-to-all group of N machines occupies O(N) space, not N*(N-1) links.
// The internal key is never returned, even for a device-restricted grant.
type sourceSet struct {
	principal  docs.Grantee
	device     string
	reciprocal string
}
type networkIndex struct {
	result    networkMap
	labels    map[docs.Grantee]string
	members   map[sourceSet][]string
	published map[sourceSet]string
	groups    map[string]map[string]bool
}

// networkInput is what one committed revision says about the network.
type networkInput struct {
	now     time.Time
	rows    []db.ListMachineSummariesRow
	grants  []db.MachineGrant
	removed map[uuid.UUID]removedAccounts
	heads   map[uuid.UUID]internalfeed.NetworkHead
	roles   []db.DirectoryRole
	groups  []db.MeshGroup
}

func projectNetwork(p principal, in networkInput) *networkMap {
	byMachine := make(map[uuid.UUID][]db.MachineGrant)
	denied := make(map[uuid.UUID]map[string]bool)
	for _, g := range in.grants {
		byMachine[g.MachineID] = append(byMachine[g.MachineID], g)
		if !grantActive(g, in.now) {
			if denied[g.MachineID] == nil {
				denied[g.MachineID] = make(map[string]bool)
			}
			denied[g.MachineID][g.ID.String()] = true
		}
	}
	idx := networkIndex{
		result: networkMap{Nodes: []networkMachine{}, Selectors: []networkSelector{}, Grants: []networkGrant{}},
		labels: make(map[docs.Grantee]string), members: make(map[sourceSet][]string), published: make(map[sourceSet]string), groups: make(map[string]map[string]bool),
	}
	for _, role := range in.roles {
		idx.labels[docs.Grantee{Type: "role", ID: role.ID.String()}] = role.Name
	}
	for _, group := range in.groups {
		idx.addGroup(group)
	}
	for kind, label := range map[string]string{"gateway": "網址閘道", "web-terminal": "網頁終端機"} {
		who := docs.Grantee{Type: kind}
		idx.labels[who] = label
		idx.members[sourceSet{principal: who}] = []string{kind}
	}
	for _, r := range in.rows {
		id := r.ID.String()
		a := decideAccess(p, db.Machine{ID: r.ID, Kind: r.Kind, OwnerUserID: r.OwnerUserID}, byMachine[r.ID], in.removed[r.ID], in.now)
		node := networkMachine{ID: id, Name: r.Name, Kind: r.Kind, Online: r.Online, CanOpen: a.full}
		if r.Kind != "LAB" {
			node.Owner = r.OwnerUsername
		}
		if h, ok := in.heads[r.ID]; ok {
			node.Address = &h.Address
			if r.Kind == "PERSONAL" {
				own := docs.Grantee{Type: "owner-machines", ID: r.OwnerUserID.String()}
				user := docs.Grantee{Type: "user", ID: r.OwnerUserID.String(), ChainRootKeyID: h.Root}
				idx.labels[own] = "同帳號"
				idx.labels[user] = r.OwnerUsername
				idx.addSource(own, id, h.DeviceKey, "")
				idx.addSource(user, id, h.DeviceKey, "")
				for _, role := range h.Roles {
					idx.addSource(docs.Grantee{Type: "role", ID: role.String()}, id, h.DeviceKey, "")
				}
			}
			for _, g := range h.Grants {
				if g.Grantee.Type == "group" && idx.groups[g.Grantee.ID][id] && !denied[r.ID][g.ID] && (g.Ports.All || len(g.Ports.Ranges) > 0) {
					idx.addSource(g.Grantee, id, h.DeviceKey, g.DeviceKey)
				}
			}
		}
		idx.result.Nodes = append(idx.result.Nodes, node)
	}
	for _, r := range in.rows {
		h := in.heads[r.ID]
		for _, g := range h.Grants {
			if denied[r.ID][g.ID] {
				continue
			}
			k := sourceSet{principal: g.Grantee, device: g.DeviceKey}
			if g.Grantee.Type == "owner-machines" {
				k.principal.ID = r.OwnerUserID.String()
			}
			if g.Grantee.Type == "group" && !idx.groups[g.Grantee.ID][r.ID.String()] {
				continue
			}
			// The ports are what the signed policy opens. Whether SSH is offered on them follows the removed logins.
			g.SSHAccounts = in.removed[r.ID].meshLogins(g, r.OwnerUserID.String(), byMachine[r.ID])
			idx.emit(k, r.ID.String(), g)
			// If a source only opted in to this specific device, share that
			// small subset separately rather than copying the entire group.
			if g.Grantee.Type == "group" {
				k.reciprocal = h.DeviceKey
				idx.emit(k, r.ID.String(), g)
			}
		}
	}
	return &idx.result
}

func (idx *networkIndex) addSource(who docs.Grantee, id, device, reciprocal string) {
	k := sourceSet{principal: who, reciprocal: reciprocal}
	idx.members[k] = append(idx.members[k], id)
	k.device = device
	idx.members[k] = []string{id}
}

func (idx *networkIndex) emit(k sourceSet, to string, g docs.Grant) {
	label, ok := idx.labels[k.principal]
	if !ok {
		return
	}
	members := idx.members[k]
	if len(members) == 0 {
		return
	}
	selector := idx.published[k]
	if selector == "" {
		selector = strconv.Itoa(len(idx.result.Selectors) + 1)
		idx.published[k] = selector
		idx.result.Selectors = append(idx.result.Selectors, networkSelector{ID: selector, Type: k.principal.Type, Label: label, Members: slices.Compact(members)})
	}
	idx.result.Grants = append(idx.result.Grants, networkGrant{To: to, Selector: selector, Ports: g.Ports, SSH: len(g.SSHAccounts) > 0})
}

// Match the signed commitment once per current roster. Never forward salts,
// signing keys, membership proofs or the private group document.
func (idx *networkIndex) addGroup(row db.MeshGroup) {
	var doc meshsigner.GroupDocument
	if row.Version < 1 || json.Unmarshal(row.Document, &doc) != nil || doc.Group.Version != uint64(row.Version) || doc.Group.GroupID != row.GroupID.String() {
		return
	}
	commitment, err := docs.GroupCommitmentFor(doc.Group, doc.Salts)
	if err != nil {
		return
	}
	raw, err := jcs.Marshal(commitment)
	if err != nil || policy.EncodeBase64URL(raw) != doc.Envelope.Payload || policy.HashBase64URL(raw) != row.HeadHash {
		return
	}
	id := doc.Group.GroupID
	idx.labels[docs.Grantee{Type: "group", ID: id}] = doc.Group.Name
	idx.groups[id] = make(map[string]bool, len(doc.Group.Members))
	for _, m := range doc.Group.Members {
		idx.groups[id][m] = true
	}
}
