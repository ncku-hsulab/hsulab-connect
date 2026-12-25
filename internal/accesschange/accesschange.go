// Package accesschange is the one way access is reduced (PROTOCOL.md 12.15). Every reduction (a revoked device or session
// key, a revoked or expired grant, a disabled user, a removed machine, a chain reset, and the owner's policy reductions) is
// one row of access_changes and one feed item of kind access_change. Record writes both in the caller's transaction. Clearing
// a change appends one feed item of the same kind with cleared set. The relay applies every item through one function.
package accesschange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/internal/apimetrics"
	"github.com/ncku-hsulab/hsulab-connect/internal/promtext"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// FeedKind is the feed item kind of every access change.
const FeedKind = "access_change"

// The change kinds. The first six are state the relay and the daemons enforce. The last seven are the owner's policy
// reductions: they are folded into the next signed policy and cleared by it.
const (
	KindDeviceKey      = "device_key"      // a chain key (a device or a Passkey), revoked, reset or carried out
	KindSessionKey     = "session_key"     // a browser session key or a web terminal key
	KindGrantRevoked   = "grant_revoked"   // a grant of one machine
	KindGrantExpired   = "grant_expired"   // a grant whose time passed
	KindUserDisabled   = "user_disabled"   // a directory user who left ACTIVE
	KindAdminRemoved   = "admin_removed"   // a user who stopped being a trusted administrator (an event, cleared at once)
	KindMachineRemoved = "machine_removed" // a machine removed from the account

	KindDisableSSH           = "disable_ssh"
	KindDisablePortalCert    = "disable_portal_cert"
	KindRemoveService        = "remove_service"
	KindUnpublishRoute       = "unpublish_route"
	KindDisableAdmins        = "disable_admins"
	KindDisableSharedServer  = "disable_shared_server"
	KindRemoveGranteeAccount = "remove_grantee_account"
)

// Kinds lists every change kind.
var Kinds = []string{
	KindDeviceKey, KindSessionKey, KindGrantRevoked, KindGrantExpired, KindUserDisabled, KindAdminRemoved, KindMachineRemoved,
	KindDisableSSH, KindDisablePortalCert, KindRemoveService, KindUnpublishRoute, KindDisableAdmins,
	KindDisableSharedServer, KindRemoveGranteeAccount,
}

// The target rule of each owner's policy reduction: "" takes no target, "service" a service name, "grantee" a
// "<grantee user or role UUID>:<POSIX account>" pair (PROTOCOL.md 12.1a, U1-U4).
var reductionRules = map[string]string{
	KindDisableSSH:           "",
	KindDisablePortalCert:    "",
	KindRemoveService:        "service",
	KindUnpublishRoute:       "service",
	KindDisableAdmins:        "",
	KindDisableSharedServer:  "",
	KindRemoveGranteeAccount: "grantee",
}

const targetMaxChars = 256

var (
	servicePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	accountPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// ValidServiceName reports whether s is a service name (the name a machine's policy and routes use).
func ValidServiceName(s string) bool { return servicePattern.MatchString(s) }

// IsPolicyReduction reports whether kind is an owner's policy reduction. Those are cleared by a later signed policy.
func IsPolicyReduction(kind string) bool {
	_, ok := reductionRules[kind]
	return ok
}

// CheckReduction validates an owner's reduction request. It returns a stable code and a message, or two empty strings.
func CheckReduction(kind, target string) (code, message string) {
	rule, ok := reductionRules[kind]
	if !ok {
		return "reduction_kind", "unknown reduction kind"
	}
	if len(target) > targetMaxChars {
		return "reduction_target", "target is too long"
	}
	switch rule {
	case "":
		if target != "" {
			return "reduction_target", "this kind takes no target"
		}
	case "service":
		if !ValidServiceName(target) {
			return "reduction_target", "target must be a service name"
		}
	case "grantee":
		granteeID, account, ok := strings.Cut(target, ":")
		if !ok {
			return "reduction_target", "target must be <grantee>:<account>"
		}
		if _, err := uuid.Parse(granteeID); err != nil {
			return "reduction_target", "grantee must be a UUID"
		}
		if !accountPattern.MatchString(account) {
			return "reduction_target", "account must be a POSIX account name"
		}
	}
	return "", ""
}

// GranteeOf splits a remove_grantee_account target into the grantee ID and the account.
func GranteeOf(target string) (granteeID, account string, ok bool) {
	return strings.Cut(target, ":")
}

// Change is one reduction of access, before it is recorded. The zero value of an ID field means it is absent.
type Change struct {
	Kind      string
	MachineID uuid.UUID // the machine a change applies to; zero for the global kinds
	// UserID is the member a change applies to. A key change needs it: a revocation counts only for the member whose
	// chain or sign-in the key belongs to (PROTOCOL.md 12.35, rule 5).
	UserID  uuid.UUID
	GrantID uuid.UUID
	KeyID   string
	Target  string
	// Reason says why the change happened (for example rights_reduced, reset, directory). It is informational for the
	// relay, but it is the only record of why a device key has no signed document.
	Reason   string
	ChainSeq int32  // device and session keys: the chain position of the revocation
	HeadHash string // device and session keys: the canonical chain head at ChainSeq
	// Envelope is the canonical signed hsulab.key-revocation/1 document of a device_key revocation, when it has one.
	Envelope   []byte
	Actor      uuid.UUID
	ServerTime time.Time // zero means now; stored in whole seconds
}

// Recorded is a change after Record: its ID, the feed seq of its item, and the change as stored.
type Recorded struct {
	ID     uuid.UUID
	Seq    int64
	Change Change
}

// Record makes one reduction of access: it appends the feed item of kind access_change and inserts the row that the
// snapshot and the policy folds read. The caller runs it in the transaction that makes the reduction, so the state and the
// item commit together.
func Record(ctx context.Context, q *db.Queries, c Change) (Recorded, error) {
	if err := c.check(); err != nil {
		return Recorded{}, err
	}
	if c.ServerTime.IsZero() {
		c.ServerTime = time.Now()
	}
	c.ServerTime = c.ServerTime.UTC().Truncate(time.Second)
	id := uuid.New()
	seq, err := store.AppendFeed(ctx, q, FeedKind, machineRef(c.MachineID), payload(id, c, false))
	if err != nil {
		return Recorded{}, err
	}
	if _, err := q.InsertAccessChange(ctx, db.InsertAccessChangeParams{
		ID:          id,
		FeedSeq:     seq,
		Kind:        c.Kind,
		MachineID:   nullUUID(c.MachineID),
		UserID:      nullUUID(c.UserID),
		GrantID:     nullUUID(c.GrantID),
		KeyID:       nullText(c.KeyID),
		Target:      c.Target,
		Reason:      c.Reason,
		ChainSeq:    nullInt4(c.Kind, c.ChainSeq),
		HeadHash:    nullText(c.HeadHash),
		Envelope:    c.Envelope,
		ActorUserID: nullUUID(c.Actor),
		ServerTime:  pgtype.Timestamptz{Time: c.ServerTime, Valid: true},
	}); err != nil {
		return Recorded{}, err
	}
	apimetrics.AccessChanges.Inc(promtext.OneOf(c.Kind, Kinds...), changeSource(c))
	return Recorded{ID: id, Seq: seq, Change: c}, nil
}

// ClearPolicyReductions clears the policy reductions of a machine that a policy version fed at policySeq supersedes:
// those whose feed item comes before it (acceptance order, PROTOCOL.md 12.20). Each cleared change is fed as one cleared
// item of the same kind.
func ClearPolicyReductions(ctx context.Context, q *db.Queries, machineID uuid.UUID, policySeq int64) error {
	rows, err := q.ClearReductionsAcceptedBefore(ctx, db.ClearReductionsAcceptedBeforeParams{
		MachineID: machineID, PolicySeq: policySeq,
	})
	if err != nil {
		return err
	}
	return feedCleared(ctx, q, rows)
}

// ClearUserDisabled clears the disabled state of a user who is ACTIVE again, and feeds the cleared items.
func ClearUserDisabled(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	rows, err := q.ClearUserDisabledChanges(ctx, uuid.NullUUID{UUID: userID, Valid: true})
	if err != nil {
		return err
	}
	return feedCleared(ctx, q, rows)
}

// AdminRemoved records that userID stopped being a trusted administrator (PROTOCOL.md 12.28) and clears it at once:
// the relay ends the user's open streams under the "admin" pseudo-grant and pushes the directory proof to the daemons
// when the item arrives, and there is nothing to replay later. The user's own grants are not touched.
func AdminRemoved(ctx context.Context, q *db.Queries, userID uuid.UUID) error {
	rec, err := Record(ctx, q, Change{Kind: KindAdminRemoved, UserID: userID, Reason: "rights_reduced"})
	if err != nil {
		return err
	}
	rows, err := q.ClearChange(ctx, rec.ID)
	if err != nil {
		return err
	}
	return feedCleared(ctx, q, rows)
}

// ExpireGrants records the expiry of every grant whose time has passed and that no change records yet. It returns how many
// it recorded. Repeated runs record nothing twice.
func ExpireGrants(ctx context.Context, q *db.Queries, now time.Time) (int, error) {
	grants, err := q.ListGrantsExpiredUnrecorded(ctx, db.ListGrantsExpiredUnrecordedParams{
		Now: pgtype.Timestamptz{Time: now, Valid: true}, MaxRows: 500,
	})
	if err != nil {
		return 0, err
	}
	for _, g := range grants {
		if _, err := Record(ctx, q, Change{
			Kind: KindGrantExpired, MachineID: g.MachineID, GrantID: g.ID, ServerTime: now,
		}); err != nil {
			return 0, err
		}
	}
	return len(grants), nil
}

// SnapshotItem is a change in force in the snapshot: the feed item it was announced with, at its own feed seq.
func SnapshotItem(row db.AccessChange) map[string]any {
	c := fromRow(row)
	item := payload(row.ID, c, false)
	item["kind"] = FeedKind
	item["seq"] = row.FeedSeq
	if c.MachineID != uuid.Nil {
		item["machineId"] = c.MachineID.String()
	}
	return item
}

// ChangeOf reads a stored change back, for callers that need the row as a Change.
func ChangeOf(row db.AccessChange) Change { return fromRow(row) }

// check rejects a change that names too little to be applied.
func (c Change) check() error {
	known := false
	for _, k := range Kinds {
		if k == c.Kind {
			known = true
			break
		}
	}
	if !known {
		return fmt.Errorf("accesschange: unknown kind %q", c.Kind)
	}
	switch c.Kind {
	case KindDeviceKey:
		if c.KeyID == "" || c.UserID == uuid.Nil {
			return fmt.Errorf("accesschange: %s needs a key and its member", c.Kind)
		}
		if len(c.Envelope) == 0 && c.Reason == "" {
			return fmt.Errorf("accesschange: %s of %s has neither a signed document nor a reason", c.Kind, c.KeyID)
		}
	case KindSessionKey:
		if c.KeyID == "" || c.UserID == uuid.Nil {
			return fmt.Errorf("accesschange: %s needs a key and its member", c.Kind)
		}
	case KindGrantRevoked, KindGrantExpired:
		if c.GrantID == uuid.Nil || c.MachineID == uuid.Nil {
			return fmt.Errorf("accesschange: %s needs a grant and its machine", c.Kind)
		}
	case KindUserDisabled, KindAdminRemoved:
		if c.UserID == uuid.Nil {
			return fmt.Errorf("accesschange: %s needs a user", c.Kind)
		}
	default:
		if c.MachineID == uuid.Nil {
			return fmt.Errorf("accesschange: %s needs a machine", c.Kind)
		}
	}
	if (c.Kind == KindDeviceKey || c.Kind == KindSessionKey || c.Kind == KindUserDisabled || c.Kind == KindAdminRemoved) && c.MachineID != uuid.Nil {
		return fmt.Errorf("accesschange: %s is global and names no machine", c.Kind)
	}
	if len(c.Envelope) > 0 && c.Kind != KindDeviceKey {
		return errors.New("accesschange: only a device key revocation has a signed document")
	}
	return nil
}

// payload is the feed payload of a change. The machine is not in it: the feed line carries the item's machineId column.
// The payload keys do not include "kind", "seq" or "machineId", which the feed line sets.
func payload(id uuid.UUID, c Change, cleared bool) map[string]any {
	p := map[string]any{
		"changeId":   id.String(),
		"changeKind": c.Kind,
		"serverTime": c.ServerTime.UTC().Format(time.RFC3339),
	}
	if c.UserID != uuid.Nil {
		p["userId"] = c.UserID.String()
	}
	if c.GrantID != uuid.Nil {
		p["grantId"] = c.GrantID.String()
	}
	if c.KeyID != "" {
		p["keyId"] = c.KeyID
	}
	if c.Target != "" {
		p["target"] = c.Target
	}
	if c.Reason != "" {
		p["reason"] = c.Reason
	}
	if c.Kind == KindDeviceKey || c.Kind == KindSessionKey {
		p["revokedAtChainSeq"] = c.ChainSeq
		p["revokedAtHeadHash"] = c.HeadHash
	}
	if len(c.Envelope) > 0 {
		p["keyRevocation"] = json.RawMessage(c.Envelope)
	}
	if cleared {
		p["cleared"] = true
	}
	return p
}

// feedCleared appends one cleared item per row, of the row's own kind and machine.
func feedCleared(ctx context.Context, q *db.Queries, rows []db.AccessChange) error {
	for _, row := range rows {
		c := fromRow(row)
		if _, err := store.AppendFeed(ctx, q, FeedKind, machineRef(c.MachineID), payload(row.ID, c, true)); err != nil {
			return err
		}
		apimetrics.AccessChangesCleared.Inc(promtext.OneOf(c.Kind, Kinds...))
	}
	return nil
}

// changeSource names who made a change, for metrics: expiry for a grant whose time passed, user when a person acted, else
// system (directory sync, machine removal, chain resets the server carries out).
func changeSource(c Change) string {
	switch {
	case c.Kind == KindGrantExpired:
		return "expiry"
	case c.Actor != uuid.Nil:
		return "user"
	}
	return "system"
}

// fromRow reads a stored row as a Change.
func fromRow(row db.AccessChange) Change {
	c := Change{
		Kind:       row.Kind,
		MachineID:  row.MachineID.UUID,
		UserID:     row.UserID.UUID,
		GrantID:    row.GrantID.UUID,
		KeyID:      row.KeyID.String,
		Target:     row.Target,
		Reason:     row.Reason,
		HeadHash:   row.HeadHash.String,
		Envelope:   row.Envelope,
		Actor:      row.ActorUserID.UUID,
		ServerTime: row.ServerTime.Time.UTC(),
	}
	if row.ChainSeq.Valid {
		c.ChainSeq = row.ChainSeq.Int32
	}
	return c
}

func machineRef(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

func nullUUID(id uuid.UUID) uuid.NullUUID {
	return uuid.NullUUID{UUID: id, Valid: id != uuid.Nil}
}

func nullText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

// nullInt4 stores the chain position of a device or session key revocation, and nothing for the other kinds.
func nullInt4(kind string, n int32) pgtype.Int4 {
	if kind != KindDeviceKey && kind != KindSessionKey {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: n, Valid: true}
}
