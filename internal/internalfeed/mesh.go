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
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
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
	body, err := fittingMeshView(rows, keys, func(rows []db.MeshOwnerViewRow) ([]byte, error) {
		return encodeMeshView(id, rows, peers, edges, approval)
	})
	if err != nil {
		http.Error(w, "mesh_view_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:gosec // protobuf with its own content type, for the relay
}

// fittingMeshView encodes the view with the owner's current chain as proof. When that does not fit (the chain is over the
// protocol limit, or the frame is too small to repeat it for every machine), it keeps the shorter proofs the rules were
// signed with, so a long chain closes at most the machines whose proof stops before a revocation.
func fittingMeshView(rows []db.MeshOwnerViewRow, chain []db.UserDeviceKey, encode func([]db.MeshOwnerViewRow) ([]byte, error)) ([]byte, error) {
	if current, err := currentProofs(rows, chain); err == nil {
		if body, err := encode(current); err == nil {
			return body, nil
		}
	}
	return encode(rows)
}

// currentProofs gives the newest rules of each personal machine the owner's whole current chain as their proof, so that
// it reaches the position of every revocation (PROTOCOL.md 12.34, rule 3). The signature covers the payload only.
func currentProofs(rows []db.MeshOwnerViewRow, chain []db.UserDeviceKey) ([]db.MeshOwnerViewRow, error) {
	if len(chain) == 0 || len(chain) > policy.MaxChainLinks {
		return nil, errMeshView
	}
	links, err := devicechain.Links(chain)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(rows)
	for i := range out {
		if newest := i+1 == len(out) || out[i+1].ID != out[i].ID; !newest {
			continue
		}
		env, err := policy.DecodeEnvelope(out[i].Envelope)
		if err != nil {
			return nil, err
		}
		env.Chains = []policy.ChainProof{{Links: links}}
		if out[i].Envelope, err = env.Canonical(); err != nil {
			return nil, err
		}
	}
	return out, nil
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
