package api

import (
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// postMachineLink handles POST /machines/{id}/machine-links. After a chain reset the owner's new chain has no
// MACHINE link for the machine. The daemon re-pins with `sudo hsulab connect machine reset-lock` and uploads a new
// MACHINE link signed by a key of the new chain (I4 follow-ups). The link must name the machine's own key and
// Noise key, and it is replayed on the owner's live chain like an enrollment link. Only the owner may upload it.
func (s *Server) postMachineLink(w http.ResponseWriter, r *http.Request, p principal) {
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
	if !a.owner && !a.labAdmin() {
		s.fail(w, forbidden("not_owner"))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		m, err := q.GetMachine(ctx, id)
		if err != nil {
			return internalErr(err)
		}
		if len(m.NoiseKey) != 32 {
			return unprocessable("machine_noise_key_missing", "the machine has no Noise key")
		}
		if err := s.storeMachineLink(ctx, q, p.UserID, rows, m.PublicKey, m.NoiseKey, raw); err != nil {
			return err
		}
		return s.recordAutomationSignedRaw(ctx, q, raw, &id)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"machineId": id.String(), "keyId": policy.KeyIDFor(a.machine.PublicKey)})
}
