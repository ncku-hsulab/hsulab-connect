package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

type groupSummary struct {
	ID       string   `json:"groupId"`
	Name     string   `json:"name"`
	Version  uint64   `json:"version"`
	HeadHash string   `json:"headHash"`
	Members  []string `json:"members"`
}

func (s *Server) listMeshGroups(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	if _, err := s.meshAdmin(ctx, q, p); err != nil {
		s.fail(w, err)
		return
	}
	rows, err := q.ListMeshGroups(ctx)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]groupSummary, 0, len(rows))
	for _, row := range rows {
		var d meshsigner.GroupDocument
		if err = json.Unmarshal(row.Document, &d); err != nil {
			s.fail(w, internalErr(err))
			return
		}
		items = append(items, groupSummary{d.Group.GroupID, d.Group.Name, d.Group.Version, row.HeadHash, d.Group.Members})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) saveMeshGroup(w http.ResponseWriter, r *http.Request, p principal) {
	if !p.Admin {
		s.fail(w, forbidden("not_a_signer"))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var input struct {
		Group    docs.Group      `json:"group"`
		Salts    docs.GroupSalts `json:"salts"`
		Envelope json.RawMessage `json:"envelope"`
	}
	invalid := unprocessable("mesh_group_invalid", "invalid signed machine group")
	if json.Unmarshal(raw, &input) != nil {
		s.fail(w, invalid)
		return
	}
	g := input.Group
	id, err := uuid.Parse(g.GroupID)
	if err != nil || id == uuid.Nil || id.String() != g.GroupID || strings.TrimSpace(g.Name) == "" {
		s.fail(w, invalid)
		return
	}
	env, err := policy.DecodeEnvelope(input.Envelope)
	if err != nil || len(env.Signatures) != 1 {
		s.fail(w, invalid)
		return
	}
	members := make([]uuid.UUID, len(g.Members))
	for i, m := range g.Members {
		u, e := uuid.Parse(m)
		if e != nil || u == uuid.Nil || u.String() != m {
			s.fail(w, invalid)
			return
		}
		members[i] = u
	}
	doc := meshsigner.GroupDocument{Group: g, Salts: input.Salts, Envelope: env}
	ctx := r.Context()
	var next docs.Head
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if e := lockOwnChain(ctx, q, p); e != nil {
			return e
		}
		pin, e := s.meshAdmin(ctx, q, p)
		if e != nil {
			return e
		}
		if e = q.LockMeshGroup(ctx, id); e != nil {
			return internalErr(e)
		}
		var last docs.Head
		row, e := q.GetMeshGroup(ctx, id)
		if e == nil && row.Version > 0 {
			last = docs.Head{Version: uint64(row.Version), Hash: row.HeadHash}
		} else if e != nil && !noRows(e) {
			return internalErr(e)
		}
		if g.Version != last.Version+1 || g.PrevHash != last.Hash {
			return conflict("mesh_group_changed", "refresh the group before editing")
		}
		pins := []policy.SignerChain{pin}
		revoked, e := revokedSignerKeys(ctx, q, pins)
		if e != nil {
			return e
		}
		verified, e := docs.VerifyGroupCommitment(g, input.Salts, env, identity.Authority{Verifier: s.policyVerifier(), Chains: pins, Revoked: revoked}, id.String(), last)
		if e != nil {
			return invalid
		}
		if _, e = requireNewSignature(ctx, q, p.UserID, env, forbidden("not_a_signer")); e != nil {
			return e
		}
		next = verified.Head()
		body, e := jcs.Marshal(doc)
		if e != nil || next.Version > jcs.MaxSafeInteger {
			return invalid
		}
		version := int64(next.Version)
		if e = q.InsertMeshGroup(ctx, db.InsertMeshGroupParams{GroupID: id, Version: version, HeadHash: next.Hash, Document: body, UploadedByUserID: p.UserID}); e != nil {
			return internalErr(e)
		}
		if e = q.ClearMeshGroupMembers(ctx, id); e != nil {
			return internalErr(e)
		}
		count, e := q.InsertMeshGroupMembers(ctx, db.InsertMeshGroupMembersParams{GroupID: id, Version: version, MachineIds: members})
		if e != nil {
			return internalErr(e)
		}
		if count != int64(len(members)) {
			return invalid
		}
		if e = s.audit(ctx, q, p.UserID, nil, "mesh_group_signed", id.String(), map[string]any{"version": version}); e != nil {
			return e
		}
		signer, e := meshSignerOf(ctx, q, p.UserID, env)
		if e != nil {
			return e
		}
		if s.meshSigner.ApproveGroup(ctx, signer, doc) != nil {
			return &problemError{status: http.StatusServiceUnavailable, code: "mesh_approval_unavailable", title: "Portal could not confirm the group"}
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, groupSummary{g.GroupID, g.Name, next.Version, next.Hash, g.Members})
}
