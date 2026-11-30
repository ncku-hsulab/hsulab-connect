package internalfeed

import (
	"encoding/json"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// directoryProof answers GET /internal/directory-proof with the Portal P1 envelope connect-api last
// verified (body, signature, kid) and the P2 key set it was verified with (jwks). The relay forwards
// them to daemons, which verify the signature themselves (PROTOCOL.md 12.1a, I2 follow-ups). Nothing
// here is produced by Connect: the signature is Portal's.
func (h *handler) directoryProof(w http.ResponseWriter, r *http.Request) {
	row, err := h.st.Queries().GetDirectoryProof(r.Context())
	if err != nil {
		if store.IsNoRows(err) {
			http.Error(w, "no directory proof yet", http.StatusNotFound)
			return
		}
		h.log.Error("directory proof read failed", "error", err.Error())
		http.Error(w, "directory proof unavailable", http.StatusInternalServerError)
		return
	}
	writeProof(w, row)
}

// writeProof encodes one stored proof.
func writeProof(w http.ResponseWriter, row db.DirectoryProof) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"body":      row.Body,
		"signature": row.Signature,
		"kid":       row.Kid,
		"jwks":      json.RawMessage(row.Jwks),
	})
}
