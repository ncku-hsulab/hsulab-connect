package internalfeed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/ipam"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// The size budget includes the outer control envelope (PROTOCOL.md 8.3).
const meshFrameLimit = 16 << 20

var errMeshView = errors.New("mesh view unavailable")

// The relay supplies only the authenticated machine's ID. MeshOwnerView
// scopes its peers in the same statement that reads the signed histories.
func (h *handler) meshView(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := url.ParseQuery(r.URL.RawQuery)
	id, parseErr := uuid.Parse(q.Get("machine"))
	if err != nil || parseErr != nil || id == uuid.Nil || len(q) != 1 || len(q["machine"]) != 1 {
		http.Error(w, "machine_invalid", http.StatusBadRequest)
		return
	}
	rows, err := h.st.Queries().MeshOwnerView(r.Context(), id)
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	// Read after the rules, so the chain is never older than the key that signed them.
	var keys []db.UserDeviceKey
	if len(rows) > 0 && rows[0].Kind == "PERSONAL" {
		if keys, err = h.st.Queries().ListDeviceKeysForUser(r.Context(), rows[0].OwnerUserID); err != nil {
			http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	var peers meshDiscovery
	var edges []*controlv1.MeshEdge
	if h.signer != nil && len(rows) > 0 {
		// Avoid stacking bridge waits on the relay's two-second view budget.
		edgeCtx, cancel := context.WithTimeout(r.Context(), time.Second)
		ready := make(chan []*controlv1.MeshEdge, 1)
		go func() { ready <- meshEdges(edgeCtx, h.signer, id, rows, keys) }()
		peers, err = meshNeighbors(r.Context(), h.st.Queries(), h.signer, id)
		if err != nil {
			peers = meshDiscovery{}
		}
		edges = <-ready
		cancel()
	}
	approval := func(row db.MeshOwnerViewRow) ([]byte, error) {
		if row.Version <= 0 {
			return nil, errMeshView
		}
		proof, e := h.signer.LabProof(r.Context(), row.ID.String(), uint64(row.Version), row.HeadHash)
		if e != nil {
			return nil, e
		}
		return jcs.Marshal(proof)
	}
	body, err := encodeMeshView(id, currentProofs(rows, keys), peers, edges, approval)
	if err != nil && len(keys) > 0 {
		// A long chain repeated for many machines may not fit the frame. The proofs as signed are shorter.
		body, err = encodeMeshView(id, rows, peers, edges, approval)
	}
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// currentProofs gives the newest rules of each personal machine the owner's full current chain as their proof, so that
// it reaches the position of every revocation (PROTOCOL.md 12.34). The signature covers the payload only. Rules that
// the chain cannot prove (their signer is not in it, or it is over the protocol limit) keep the proof they were signed with.
func currentProofs(rows []db.MeshOwnerViewRow, keys []db.UserDeviceKey) []db.MeshOwnerViewRow {
	if len(keys) == 0 || len(keys) > policy.MaxChainLinks {
		return rows
	}
	members := make(map[string]bool, len(keys))
	links := make([]policy.Envelope, 0, len(keys))
	for _, k := range keys {
		link, err := policy.DecodeEnvelope(k.LinkEnvelope)
		if err != nil {
			return rows
		}
		links = append(links, link)
		members[policy.KeyIDFor(k.PublicKey)] = true
	}
	out := slices.Clone(rows)
	for i, row := range rows {
		if row.Kind != "PERSONAL" || (i+1 < len(rows) && rows[i+1].ID == row.ID) {
			continue
		}
		env, err := policy.DecodeEnvelope(row.Envelope)
		if err != nil || len(env.Signatures) != 1 || !members[env.Signatures[0].KeyID] {
			continue
		}
		env.Chains = []policy.ChainProof{{Links: links}}
		if raw, err := env.Canonical(); err == nil {
			out[i].Envelope = raw
		}
	}
	return out
}

// A zero-length protobuf means withdrawal. A partial chain must never be
// mistaken for a valid snapshot. Signature verification stays on the daemon.
func marshalMeshView(origin uuid.UUID, rows []db.MeshOwnerViewRow, neighbors []*controlv1.MeshNeighbor, edges []*controlv1.MeshEdge) ([]byte, error) {
	return encodeMeshView(origin, rows, meshDiscovery{neighbors: neighbors}, edges, nil)
}

func encodeMeshView(origin uuid.UUID, rows []db.MeshOwnerViewRow, peers meshDiscovery, edges []*controlv1.MeshEdge, approval func(db.MeshOwnerViewRow) ([]byte, error)) ([]byte, error) {
	view := &controlv1.MeshView{Neighbors: peers.neighbors, GroupPairs: peers.pairs, Edges: edges}
	var machine *controlv1.MeshMachine
	var last uuid.UUID
	found := false
	budget := meshFrameLimit
	for _, row := range rows {
		if row.ID == uuid.Nil || len(row.PublicKey) != ed25519.PublicKeySize || len(row.Genesis) == 0 || len(row.Envelope) == 0 {
			return nil, errMeshView
		}
		if row.ID != last {
			if bytes.Compare(row.ID[:], last[:]) <= 0 {
				return nil, errMeshView
			}
			lease, err := ipam.FromHost(row.HostNumber)
			if err != nil {
				return nil, errMeshView
			}
			machine = &controlv1.MeshMachine{MachineId: row.ID.String(), Address: lease.IPv4.String(), PublicKey: row.PublicKey, GenesisPolicy: row.Genesis}
			view.Machines = append(view.Machines, machine)
			budget -= len(row.Genesis) + len(row.PublicKey) + len(machine.MachineId)
			last = row.ID
			found = found || row.ID == origin
		}
		if row.Version != int64(len(machine.Policies))+1 || !bytes.Equal(machine.PublicKey, row.PublicKey) || !bytes.Equal(machine.GenesisPolicy, row.Genesis) {
			return nil, errMeshView
		}
		if row.Kind == "LAB" {
			if approval == nil || row.ID != origin || row.HeadHash == "" {
				return nil, errMeshView
			}
			receipt, err := approval(row)
			if err != nil || len(receipt) == 0 {
				return nil, errMeshView
			}
			budget -= len(receipt)
			machine.Approvals = append(machine.Approvals, receipt)
		}
		budget -= len(row.Envelope)
		if budget < 0 {
			return nil, errMeshView
		}
		machine.Policies = append(machine.Policies, row.Envelope)
	}
	if !found && len(rows) > 0 {
		return nil, errMeshView
	}
	frame := &controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: view}}
	if proto.Size(frame) > meshFrameLimit {
		// Optional service proofs must not displace a valid owner history.
		view.Edges = nil
		if proto.Size(frame) > meshFrameLimit {
			return nil, errMeshView
		}
	}
	return proto.Marshal(view)
}
