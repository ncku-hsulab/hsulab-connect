package internalfeed

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// policyVersionsBatch bounds one GET /internal/policy-versions answer. The relay asks again after the last version.
const policyVersionsBatch = 50

// policyVersions answers GET /internal/policy-versions?machine=<uuid>&after=<version>: the accepted machine policies
// after a version, oldest first, as {"versions": [{version, envelope}]}. hsulabd accepts only the version after its own,
// so a machine that was offline needs each one.
func (h *handler) policyVersions(w http.ResponseWriter, r *http.Request) {
	machine, err := uuid.Parse(r.URL.Query().Get("machine"))
	if err != nil {
		http.Error(w, "machine_invalid", http.StatusBadRequest)
		return
	}
	after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if err != nil || after < 0 {
		http.Error(w, "after must be a non-negative integer", http.StatusBadRequest)
		return
	}
	rows, err := h.st.Queries().ListPolicyVersionsAfter(r.Context(), db.ListPolicyVersionsAfterParams{
		MachineID: machine, After: after, MaxRows: policyVersionsBatch,
	})
	if err != nil {
		h.log.Error("policy versions read failed", "error", err.Error())
		http.Error(w, "policy_versions_unavailable", http.StatusServiceUnavailable)
		return
	}
	versions := make([]map[string]any, 0, len(rows))
	for _, v := range rows {
		versions = append(versions, map[string]any{"version": v.Version, "envelope": string(v.Envelope)})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"versions": versions})
}
