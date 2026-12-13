package internalfeed

import (
	"log/slog"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
)

// EdgeHandler runs only behind the dedicated edge client CA.
func EdgeHandler(st *store.Store, log *slog.Logger, signer *meshsigner.Client) http.Handler {
	h := &handler{st: st, log: log, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/edge-state", h.edgeState)
	mux.HandleFunc("POST /internal/audit", h.edgeAudit)
	return mux
}

func (h *handler) edgeAudit(w http.ResponseWriter, r *http.Request) {
	if !h.authenticateEdge(w, r, "web-terminal") {
		return
	}
	items, err := decodeList[auditItem](r, MaxAuditBatch)
	if err != nil {
		http.Error(w, "invalid audit", http.StatusBadRequest)
		return
	}
	for _, item := range items {
		if item.Transport != "browser" || (item.Action != "session.open" && item.Action != "browser.refused") {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
	}
	h.writeAudit(w, r, items)
}
