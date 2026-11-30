package api

import (
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// renameMachine handles POST /machines/{id}/rename. The owner, a signer (the owner of a personal
// machine) and an administrator of a lab machine may rename. The old name keeps resolving for 30
// days through machine_aliases, and a feed item lets every daemon update its hosts block and SSH
// config within about a second (D9).
func (s *Server) renameMachine(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	a, err := s.loadAccess(r.Context(), p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !a.canApproveRequests() {
		s.fail(w, forbidden("not_a_signer"))
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if !validLabel(body.Name) {
		s.fail(w, unprocessable("machine_name", "name must be a DNS label"))
		return
	}
	if body.Name == a.machine.Name {
		s.fail(w, unprocessable("same_name", "the machine already has this name"))
		return
	}
	ctx := r.Context()
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if _, err := q.GetMachineByName(ctx, body.Name); err == nil {
			return conflict("machine_name_taken", "a machine with this name exists")
		} else if !noRows(err) {
			return internalErr(err)
		}
		if target, err := q.GetMachineAliasTarget(ctx, body.Name); err == nil && target != id {
			return conflict("machine_name_recent", "this name was used by a machine renamed within 30 days")
		} else if err != nil && !noRows(err) {
			return internalErr(err)
		}
		old := a.machine.Name
		n, err := q.UpdateMachineName(ctx, db.UpdateMachineNameParams{ID: id, Name: body.Name})
		if err != nil || n == 0 {
			return internalErr(fmt.Errorf("rename machine: %w", err))
		}
		if err := q.InsertMachineAlias(ctx, db.InsertMachineAliasParams{OldName: old, MachineID: id}); err != nil {
			return internalErr(err)
		}
		if err := s.refreshAccessViews(ctx, q, id); err != nil {
			return err
		}
		if _, err := store.AppendFeed(ctx, q, "machine_renamed", &id, map[string]any{
			"machineId": id.String(), "name": body.Name, "previousName": old,
		}); err != nil {
			return internalErr(err)
		}
		return s.audit(ctx, q, p.UserID, &id, "machine.renamed", body.Name, map[string]any{"previousName": old})
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id.String(), "name": body.Name, "previousName": a.machine.Name})
}

// machineByName handles GET /machines/by-name?name=. It resolves a current name or one renamed away
// from within the last 30 days, under the same visibility rules as GET /machines/{id}.
func (s *Server) machineByName(w http.ResponseWriter, r *http.Request, p principal) {
	name := r.URL.Query().Get("name")
	q := s.st.Queries()
	ctx := r.Context()
	id := uuid.Nil
	redirected := false
	if m, err := q.GetMachineByName(ctx, name); err == nil {
		id = m.ID
	} else if !noRows(err) {
		s.fail(w, internalErr(err))
		return
	} else if target, err := q.GetMachineAliasTarget(ctx, name); err == nil {
		id = target
		redirected = true
	} else if !noRows(err) {
		s.fail(w, internalErr(err))
		return
	}
	if id == uuid.Nil {
		s.fail(w, notFound())
		return
	}
	a, err := s.loadAccess(ctx, p, id, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	// The same MachineDetail as GET /machines/{id}: the CLI needs the machine key, Noise key and grant ID
	// from this answer for SSH and tunnels (PROTOCOL.md 12.1a).
	out, err := s.machineDetail(ctx, a)
	if err != nil {
		s.fail(w, err)
		return
	}
	out["redirectedFrom"] = nil
	if redirected {
		out["redirectedFrom"] = name
	}
	writeJSON(w, http.StatusOK, out)
}
