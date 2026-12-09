package internalfeed

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// snapshot answers GET /internal/snapshot: the current state as feed-shaped items, read in one
// repeatable-read transaction at feed position seq. The relay applies the items, then follows
// /internal/feed?after=seq. State items carry seq (the snapshot position); revocations keep their own
// feed seq. Retention may delete old feed items because current state always comes from here.
func (h *handler) snapshot(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tx, err := h.st.Pool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	seq, err := q.MaxFeedSeq(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	items := []map[string]any{}
	add := func(item map[string]any) {
		item["seq"] = seq
		items = append(items, item)
	}

	machines, err := q.ListAllMachines(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, m := range machines {
		if m.DisabledAt.Valid {
			continue
		}
		add(map[string]any{
			"kind": "machine_key", "machineId": m.ID.String(), "keyId": policy.KeyIDFor(m.PublicKey),
			"publicKey": policy.EncodeBase64URL(m.PublicKey), "ownerUserId": FeedOwner(m.Kind, m.OwnerUserID),
			"noiseKey": noiseOrEmpty(m.NoiseKey), "noiseKeyId": noiseKeyID(m.NoiseKey),
			"autoUpdate": m.AutoUpdate,
		})
		if m.PolicyVersion > 0 && m.PolicyEnvelope != nil {
			add(map[string]any{
				"kind": "policy", "machineId": m.ID.String(), "version": m.PolicyVersion,
				"headHash": m.PolicyHeadHash.String, "envelope": string(m.PolicyEnvelope),
			})
		}
		if len(m.PendingCommand) > 0 {
			var pending struct {
				ID      string           `json:"id"`
				Kind    string           `json:"kind"`
				Version *json.RawMessage `json:"version"`
			}
			if err := json.Unmarshal(m.PendingCommand, &pending); err != nil {
				h.snapshotError(w, err)
				return
			}
			item := map[string]any{"kind": "command", "machineId": m.ID.String(), "commandId": pending.ID, "commandKind": pending.Kind}
			if pending.Version != nil {
				item["version"] = string(*pending.Version)
			}
			add(item)
		}
	}

	// Tombstones (removed machines whose account removal is still queued) keep their daemon admitted
	// until the removal reports a result (PROTOCOL.md 12.1a, dashboard update pass). They carry no policy.
	tombstones, err := q.ListActiveTombstones(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, t := range tombstones {
		add(map[string]any{
			"kind": "machine_key", "machineId": t.MachineID.String(), "keyId": policy.KeyIDFor(t.PublicKey),
			"publicKey": policy.EncodeBase64URL(t.PublicKey), "ownerUserId": t.OwnerUserID.String(),
			"noiseKey": noiseOrEmpty(t.NoiseKey), "noiseKeyId": noiseKeyID(t.NoiseKey),
			"autoUpdate": false, "removed": true,
		})
	}

	keys, err := q.ListActiveCLIDeviceKeys(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, k := range keys {
		if len(k.PublicKey) != 32 {
			continue
		}
		add(map[string]any{
			"kind": "user_chain", "userId": k.UserID.String(), "keyId": policy.KeyIDFor(k.PublicKey),
			"publicKey": policy.EncodeBase64URL(k.PublicKey), "revoked": false,
		})
	}

	terminals, err := q.ListLiveTerminalKeys(ctx, pgtype.Timestamptz{Time: time.Now(), Valid: true})
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, k := range terminals {
		item := TerminalKeyItem(k)
		item["kind"] = "terminal_key"
		add(item)
	}

	// Revoked device keys are current state, read from the rows that keep them (feed items are deleted by retention).
	// A signed revocation carries its hsulab.key-revocation/1 envelope (protocol v0.9); a legacy or system revocation has
	// none. Positions are the stored ones, and the relay replays each item on Welcome like a live feed item.
	revokedKeys, err := adminroster.LoadRevokedKeys(ctx, q)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, rk := range revokedKeys {
		// Only signed revocations are delivered (C-2): an unsigned one has no document a daemon can check.
		if rk.Envelope == nil {
			continue
		}
		item := map[string]any{
			"kind": "revocation", "revocationKind": "device_key", "keyId": rk.KeyID,
			"revokedAtChainSeq": rk.ChainSeq, "revokedAtHeadHash": rk.HeadHash,
		}
		if rk.Envelope != nil {
			item["keyRevocation"] = json.RawMessage(rk.Envelope)
		}
		add(item)
	}
	grants, err := q.ListRevokedGrants(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, g := range grants {
		add(map[string]any{
			"kind": "revocation", "revocationKind": "grant", "grantId": g.ID.String(), "machineId": g.MachineID.String(),
		})
	}
	disabled, err := q.ListDisabledDirectoryUsers(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, id := range disabled {
		add(map[string]any{"kind": "revocation", "revocationKind": "user_disabled", "userId": id.String()})
	}

	reds, err := q.ListActiveReductions(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, rd := range reds {
		// Each reduction keeps the feed seq it was announced at, like revocations.
		items = append(items, map[string]any{
			"seq": rd.FeedSeq, "kind": "reduction", "machineId": rd.MachineID.String(),
			"reductionId": rd.ID.String(), "reductionKind": rd.Kind, "target": rd.Target,
			"serverTime": rd.ServerTime.Time.UTC().Format(time.RFC3339),
		})
	}

	routes, err := q.ListAllRouteAttachments(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, rt := range routes {
		add(map[string]any{
			"kind": "route_attach", "machineId": rt.MachineID.String(), "routeId": rt.RouteID.String(),
			"service": rt.Service, "port": rt.Port,
		})
	}

	queued, err := q.ListQueuedAccountRemovalFeedItems(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, qr := range queued {
		// A queued removal is current state: the relay keeps it until the daemon answers or it expires.
		var p struct {
			RemovalID string          `json:"removalId"`
			Envelope  json.RawMessage `json:"envelope"`
			ExpiresAt string          `json:"expiresAt"`
		}
		if err := json.Unmarshal(qr.Payload, &p); err != nil || !qr.MachineID.Valid {
			h.snapshotError(w, errors.New("queued account removal payload"))
			return
		}
		add(map[string]any{
			"kind": "account_removal", "machineId": qr.MachineID.UUID.String(),
			"removalId": p.RemovalID, "envelope": p.Envelope, "expiresAt": p.ExpiresAt,
		})
	}

	views, err := q.ListAccessViewStates(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	for _, v := range views {
		add(map[string]any{
			"kind": "access_view", "ownerUserId": v.OwnerUserID.String(), "version": v.Version,
			"entries": json.RawMessage(v.Entries),
		})
	}

	// The administrator roster chain (hsulab.admin-roster/1) is current state too: a relay that boots from this snapshot
	// must hold it before it admits daemons.
	chain, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		h.snapshotError(w, err)
		return
	}
	if len(chain) > 0 {
		envelopes := make([]json.RawMessage, 0, len(chain))
		for _, row := range chain {
			envelopes = append(envelopes, json.RawMessage(row.Envelope))
		}
		add(map[string]any{"kind": "admin_roster", "version": chain[len(chain)-1].Version, "envelopes": envelopes})
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"seq": seq, "items": items})
}

func (h *handler) snapshotError(w http.ResponseWriter, err error) {
	h.log.Error("snapshot read failed", "error", err.Error())
	http.Error(w, "snapshot unavailable", http.StatusInternalServerError)
}

func noiseOrEmpty(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	return policy.EncodeBase64URL(b)
}

func noiseKeyID(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	return policy.KeyIDFor(b)
}

// TerminalKeyItem is the relay's view of a web terminal key (PROTOCOL.md 12.8): feed kind terminal_key, and the
// same fields in the snapshot for every live key.
func TerminalKeyItem(k db.TerminalKey) map[string]any {
	return map[string]any{
		"userId": k.UserID.String(), "machineId": k.MachineID.String(), "keyId": k.KeyID,
		"publicKey": policy.EncodeBase64URL(k.PublicKey), "noiseKey": policy.EncodeBase64URL(k.NoiseKey),
		"openUntil": k.OpenUntil.Time.UTC().Format(time.RFC3339Nano), "expiresAt": k.ExpiresAt.Time.UTC().Format(time.RFC3339Nano),
	}
}

// FeedOwner is the ownerUserId a machine_key item carries. A lab machine acts as no person, so it has
// none: the relay then gives its daemon no access view and refuses its outbound streams (2026-12-08).
func FeedOwner(kind string, owner uuid.UUID) string {
	if kind == "LAB" {
		return ""
	}
	return owner.String()
}
