package internalfeed

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// MaxReportBatch bounds one POST /internal/reports body.
const MaxReportBatch = 500

// reports consumes the relay's typed reports (PROTOCOL.md 8.9, 12.1, S4). The relay builds each item from a plain daemon
// report frame that arrived over the machine's authenticated connection, so the item's machineId is that machine. Every
// item has a type and a machineId. Two items carry their own machine signature and are verified here against the machine
// key pinned in the database: host_keys and grant_notice.
//
//	inventory      {hash, cpuModel, cpuCores, memoryTotalBytes, gpus, disks}  written when the hash changes
//	host_keys      {signedDocument}                                           verified, then stored
//	policy_result  {version, ok, errorCode}                                   applied state
//	command_result {commandId, ok, errorCode}                                 clears the pending command
//	grant_notice   {notice}                                                   logged only (see report)
//	route_state    {routes: [{routeId, health}]}                              replaces the stored route health
//	directory_status {trusted, kid}                                           stored; untrusted means a Portal key re-pin is needed
//	account_removal_result  {removalId, ok, errorCode}                         terminal result of a removal
//	account_create_result   {confirmationId, ok, errorCode}                    terminal result of a confirmation (created|failed)
//	local_accounts {accounts}                                                 the full account ledger
//	sshd_status    {listening, hostKeys, accounts, loginAccounts}             stored sshd state
//	daemon_hello  {daemonVersion, os, policyVersion}                          on every activation: version, OS, applied policy
//	session        {sessionId, ...}                                           written by the relay for a spliced pipe
func (h *handler) reports(w http.ResponseWriter, r *http.Request) {
	items, err := decodeList[map[string]any](r, MaxReportBatch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	q := h.st.Queries()
	for _, it := range items {
		apply := h.applyReport
		switch str(it, "type") {
		case "host_keys":
			// The signed host keys document is verified here against the machine key pinned in the database, whatever the
			// relay checked (storeHostKeys), as a grant notice is.
			apply = h.applyHostKeys
		case "session":
			// The relay's own record of a spliced pipe, not a daemon frame: it is written by the relay.
		case "grant_notice":
			// The notice carries the machine's own signature (grant_notice_out): verified against the pinned key here too.
			apply = h.applyGrantNotice
		}
		if err := apply(r, q, it); err != nil {
			if errors.Is(err, errBadReport) {
				h.log.Warn("report item rejected", "type", str(it, "type"))
				continue
			}
			h.log.Error("report write failed", "type", str(it, "type"), "error", err.Error())
			http.Error(w, "report write failed", http.StatusInternalServerError)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

var errBadReport = errors.New("bad report item")

// resultCode stores a stable error code; an empty code (success) is NULL.
func resultCode(code string) pgtype.Text {
	return pgtype.Text{String: code, Valid: code != ""}
}

func (h *handler) applyReport(r *http.Request, q *db.Queries, it map[string]any) error {
	ctx := r.Context()
	machineID, err := uuid.Parse(str(it, "machineId"))
	if err != nil {
		return errBadReport
	}
	switch str(it, "type") {
	case "inventory":
		raw, err := json.Marshal(it)
		if err != nil {
			return errBadReport
		}
		hash := str(it, "hash")
		if len(hash) != 64 {
			return errBadReport
		}
		_, err = q.SetMachineInventory(ctx, db.SetMachineInventoryParams{
			ID: machineID, Inventory: raw, InventoryHash: pgtype.Text{String: hash, Valid: true},
		})
		return err
	case "policy_result":
		if okBool(it, "ok") {
			version, ok := it["version"].(float64)
			if !ok || version < 1 {
				return errBadReport
			}
			_, err := q.SetAppliedPolicyVersion(ctx, db.SetAppliedPolicyVersionParams{
				ID: machineID, Version: pgtype.Int8{Int64: int64(version), Valid: true},
			})
			return err
		}
		h.log.Warn("policy rejected by daemon", "machine", machineID.String(), "code", str(it, "errorCode"))
		return nil
	case "command_result":
		commandID := str(it, "commandId")
		if commandID == "" {
			return errBadReport
		}
		_, err := q.ClearPendingCommand(ctx, db.ClearPendingCommandParams{ID: machineID, CommandID: commandID})
		return err
	case "grant_notice":
		// The notice must reach the owner by push and email through Portal P3, which has no topic
		// for it yet. Until one exists the relay's copy is only counted here.
		h.log.Debug("grant notice received, not yet delivered", "machine", machineID.String())
		return nil
	case "account_removal_result":
		// Terminal for the removal: a result only changes a queued removal (T-B3, PROTOCOL.md 12.1a).
		removalID, err := uuid.Parse(str(it, "removalId"))
		if err != nil {
			return errBadReport
		}
		status := "failed"
		if okBool(it, "ok") {
			status = "succeeded"
		}
		_, err = q.SetAccountRemovalResult(ctx, db.SetAccountRemovalResultParams{
			MachineID: machineID, RemovalID: removalID, Status: status, ResultCode: resultCode(str(it, "errorCode")),
		})
		return err
	case "account_create_result":
		confirmationID, err := uuid.Parse(str(it, "confirmationId"))
		if err != nil {
			return errBadReport
		}
		status := "failed"
		if okBool(it, "ok") {
			status = "created"
		}
		// Only an approved confirmation of this machine takes a result, once.
		row, err := pending.Get(ctx, q, pending.KindAccountConfirmation, confirmationID)
		if err != nil || row.MachineID.UUID != machineID {
			return nil //nolint:nilerr // an unknown or foreign confirmation is ignored, as before
		}
		_, err = pending.Settle(ctx, q, pending.KindAccountConfirmation, confirmationID, pending.AccountConfirmationOutcome{
			Result: status, Code: str(it, "errorCode"), At: time.Now().UTC(),
		})
		if errors.Is(err, pending.ErrNotPending) {
			return nil
		}
		return err
	case "route_state":
		return h.storeRouteState(ctx, q, machineID, it)
	case "directory_status":
		// The latest report replaces the stored state. An untrusted kid makes the machine need a Portal key re-pin
		// (MachineDetail.needsPortalKeyRepin). Only the kid string is kept; it is never logged as key material.
		trusted := okBool(it, "trusted")
		kid := pgtype.Text{String: str(it, "kid"), Valid: str(it, "kid") != ""}
		if _, err := q.SetMachineDirectoryStatus(ctx, db.SetMachineDirectoryStatusParams{
			Trusted: trusted, Kid: kid, MachineID: machineID,
		}); err != nil {
			return err
		}
		if !trusted {
			h.log.Warn("portal key untrusted, machine needs a Portal key re-pin", "machine", machineID.String())
		}
		return nil
	case "local_accounts":
		return h.storeLocalAccounts(ctx, q, machineID, it)
	case "sshd_status":
		return h.storeSshdStatus(ctx, q, machineID, it)
	case "session":
		return h.storeSession(ctx, q, machineID, it)
	case "daemon_hello":
		return h.storeDaemonHello(ctx, q, machineID, it)
	default:
		return errBadReport
	}
}

// applyHostKeys stores a host_keys report after verifying it (storeHostKeys).
func (h *handler) applyHostKeys(r *http.Request, q *db.Queries, it map[string]any) error {
	machineID, err := uuid.Parse(str(it, "machineId"))
	if err != nil {
		return errBadReport
	}
	return h.storeHostKeys(r.Context(), q, machineID, str(it, "signedDocument"))
}

// storeHostKeys verifies the signed host-keys document against the machine's stored key and keeps the verified payload.
// A document that does not verify, names another machine, or is older than the stored one is rejected: a replayed
// older document signed by the same machine cannot roll its host keys back.
func (h *handler) storeHostKeys(ctx context.Context, q *db.Queries, machineID uuid.UUID, encoded string) error {
	raw, err := policy.DecodeBase64URL(encoded)
	if err != nil {
		return errBadReport
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return errBadReport
	}
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		return errBadReport
	}
	key := policy.PinnedKey{ID: policy.KeyIDFor(m.PublicKey), Type: policy.KeyTypeEd25519, Public: m.PublicKey}
	hk, err := policy.AcceptHostKeys(env, key, policy.Verifier{})
	if err != nil || hk.MachineID != machineID.String() {
		h.log.Warn("host keys rejected", "machine", machineID.String())
		return errBadReport
	}
	if len(m.HostKeys) > 0 {
		var prev policy.HostKeys
		if err := json.Unmarshal(m.HostKeys, &prev); err == nil && hk.IssuedAt.Before(prev.IssuedAt.Time) {
			h.log.Warn("host keys rejected: older than the stored document", "machine", machineID.String())
			return errBadReport
		}
	}
	stored, err := json.Marshal(hk)
	if err != nil {
		return err
	}
	// The envelope is kept as the machine signed it (canonical JSON), so clients can verify it themselves.
	envelope, err := env.Canonical()
	if err != nil {
		return err
	}
	_, err = q.SetHostKeys(ctx, db.SetHostKeysParams{ID: machineID, HostKeys: stored, HostKeysEnvelope: envelope})
	return err
}

// storeRouteState replaces the route health of a machine with the daemon's report (PROTOCOL.md
// 12.1a, route_state). Health names arrive as ROUTE_HEALTH_*; unknown names are stored as
// UNSPECIFIED. Route IDs that are not UUIDs are dropped.
func (h *handler) storeRouteState(ctx context.Context, q *db.Queries, machineID uuid.UUID, it map[string]any) error {
	routes, ok := it["routes"].([]any)
	if !ok {
		return errBadReport
	}
	if len(routes) > MaxRouteStateEntries {
		return errBadReport
	}
	type entry struct {
		id     uuid.UUID
		health string
	}
	entries := make([]entry, 0, len(routes))
	for _, raw := range routes {
		m, ok := raw.(map[string]any)
		if !ok {
			return errBadReport
		}
		id, err := uuid.Parse(str(m, "routeId"))
		if err != nil {
			continue
		}
		entries = append(entries, entry{id: id, health: routeHealthName(str(m, "health"))})
	}
	if err := q.DeleteRouteStateForMachine(ctx, machineID); err != nil {
		return err
	}
	for _, e := range entries {
		if err := q.InsertRouteState(ctx, db.InsertRouteStateParams{MachineID: machineID, RouteID: e.id, Health: e.health}); err != nil {
			return err
		}
	}
	return nil
}

// MaxRouteStateEntries bounds one route_state report.
const MaxRouteStateEntries = 1000

// routeHealthName maps the protocol enum name to the stored value.
func routeHealthName(s string) string {
	switch s {
	case "ROUTE_HEALTH_OK":
		return "OK"
	case "ROUTE_HEALTH_SERVICE_DOWN":
		return "SERVICE_DOWN"
	case "ROUTE_HEALTH_PORT_NOT_LISTENING":
		return "PORT_NOT_LISTENING"
	default:
		return "UNSPECIFIED"
	}
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func okBool(m map[string]any, k string) bool {
	b, _ := m[k].(bool)
	return b
}

// storeDaemonHello keeps the daemon's version and OS, and records the policy version it holds as
// applied: the daemon accepted it before it said Hello (PROTOCOL.md 6). Daemons that do not send
// PolicyResult still converge this way on their next connection.
func (h *handler) storeDaemonHello(ctx context.Context, q *db.Queries, machineID uuid.UUID, it map[string]any) error {
	text := func(key string, limit int) pgtype.Text {
		v := str(it, key)
		if v == "" || len(v) > limit {
			return pgtype.Text{}
		}
		return pgtype.Text{String: v, Valid: true}
	}
	if _, err := q.SetMachineDaemonInfo(ctx, db.SetMachineDaemonInfoParams{
		ID: machineID, DaemonVersion: text("daemonVersion", 32), Os: text("os", 40),
	}); err != nil {
		return err
	}
	if version, ok := it["policyVersion"].(float64); ok && version >= 1 {
		if _, err := q.SetAppliedPolicyVersion(ctx, db.SetAppliedPolicyVersionParams{
			ID: machineID, Version: pgtype.Int8{Int64: int64(version), Valid: true},
		}); err != nil {
			return err
		}
	}
	return nil
}

// applyGrantNotice verifies a grant notice against the machine key pinned in the database (its own machine signature, as
// the relay checks it) and then logs it as the report it is.
func (h *handler) applyGrantNotice(r *http.Request, q *db.Queries, it map[string]any) error {
	ctx := r.Context()
	machineID, err := uuid.Parse(str(it, "machineId"))
	if err != nil {
		return errBadReport
	}
	raw, err := policy.DecodeBase64URL(str(it, "notice"))
	if err != nil {
		return errBadReport
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return errBadReport
	}
	m, err := q.GetMachine(ctx, machineID)
	if store.IsNoRows(err) {
		return errBadReport
	}
	if err != nil {
		return err
	}
	pinned := policy.PinnedKey{ID: policy.KeyIDFor(m.PublicKey), Type: policy.KeyTypeEd25519, Public: m.PublicKey}
	notice, err := policy.AcceptGrantNotice(env, pinned, policy.Verifier{})
	if err != nil || notice.MachineID != machineID.String() {
		return errBadReport
	}
	return h.applyReport(r, q, it)
}
