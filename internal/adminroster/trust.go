package adminroster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// ErrUnverified means the stored administrator roster does not verify against the pinned genesis. Roster writes and
// every administrator-derived trust decision are refused until the stored chain is fixed (fail closed, H5).
var ErrUnverified = errors.New("admin roster does not verify")

// Rejects lists the users that cannot pin a roster signer, by reason, in the order the checks run.
type Rejects struct {
	NoChain    []string
	NotPasskey []string
	NotPortal  []string
}

// Pins is the one rule that decides which administrator chain roots may sign for the lab (M3, H3). A user needs an active
// chain whose root is a Passkey and is listed among the user's passkeys in Portal's directory. Users that fail are
// returned in Rejects; the roster drafts refuse them, and trust decisions leave them out.
func Pins(ctx context.Context, q *db.Queries, ids []uuid.UUID) ([]policy.SignerChain, Rejects, error) {
	pins := make([]policy.SignerChain, 0, len(ids))
	var rej Rejects
	for _, id := range ids {
		rows, err := q.ListDeviceKeysForUser(ctx, id)
		if err != nil {
			return nil, rej, err
		}
		root, kind, ok := activeChainRoot(rows)
		if !ok {
			rej.NoChain = append(rej.NoChain, id.String())
			continue
		}
		if kind != "PASSKEY" {
			rej.NotPasskey = append(rej.NotPasskey, id.String())
			continue
		}
		du, err := q.GetDirectoryUser(ctx, id)
		if err != nil && !store.IsNoRows(err) {
			return nil, rej, err
		}
		if store.IsNoRows(err) || !slices.Contains(du.PasskeyKeyIds, root) {
			rej.NotPortal = append(rej.NotPortal, id.String())
			continue
		}
		pins = append(pins, policy.SignerChain{UserID: id.String(), RootKeyID: root})
	}
	slices.SortFunc(pins, func(a, b policy.SignerChain) int { return strings.Compare(a.UserID, b.UserID) })
	return pins, rej, nil
}

// activeChainRoot returns the chain root of a user's rows (its key ID and kind) when it is not revoked.
func activeChainRoot(rows []db.UserDeviceKey) (keyID, kind string, ok bool) {
	for _, k := range rows {
		if k.ChainSeq == 0 {
			if k.RevokedAt.Valid {
				return "", "", false
			}
			return policy.KeyIDFor(k.PublicKey), k.Kind, true
		}
	}
	return "", "", false
}

// Candidates returns the administrators a pin may name. Once a roster exists they are the verified roster's
// administrators; before that they are the directory rule (ACTIVE, admin, not automation).
func Candidates(ctx context.Context, q *db.Queries) ([]uuid.UUID, error) {
	latest, err := q.GetLatestAdminRosterVersion(ctx)
	if err != nil {
		if !store.IsNoRows(err) {
			return nil, err
		}
		users, err := q.ListRosterAdminUsers(ctx)
		if err != nil {
			return nil, err
		}
		ids := make([]uuid.UUID, 0, len(users))
		for _, u := range users {
			ids = append(ids, u.ID)
		}
		return ids, nil
	}
	doc, err := decodeRoster(latest.Envelope)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(doc.Admins))
	for _, a := range doc.Admins {
		id, err := uuid.Parse(a.UserID)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// Trust answers which administrators may sign for lab machines. It replays the stored roster (CheckStored's rule) whenever
// the latest version changes, and refuses with ErrUnverified while that replay fails.
type Trust struct {
	V policy.Verifier
	// Pin is the genesis hash. Empty means the stored genesis is trusted (trust on first use), as at acceptance.
	Pin string
	Log *slog.Logger

	refused atomic.Int64
	mu      sync.Mutex
	key     string
	verr    error
}

// Refusals counts the trust decisions refused because the stored roster does not verify (the metric).
func (t *Trust) Refusals() int64 { return t.refused.Load() }

// Check returns ErrUnverified when the stored roster does not verify. Database errors are returned as they are and not
// cached, so a transient failure does not refuse until the next version.
func (t *Trust) Check(ctx context.Context, q *db.Queries) error {
	latest, err := q.GetLatestAdminRosterVersion(ctx)
	if err != nil {
		if store.IsNoRows(err) {
			// H-7: once a genesis is pinned, an empty roster table is not a trusted state. There is no fallback to the
			// directory's flags: the pinned genesis must be stored (and verify) before any administrator decision.
			if t.Pin != "" {
				return fmt.Errorf("%w: the pinned genesis is not stored", ErrUnverified)
			}
			return nil
		}
		return err
	}
	key := fmt.Sprintf("%d:%s", latest.Version, latest.Hash)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.key != key {
		verr, dberr := t.verify(ctx, q)
		if dberr != nil {
			return dberr
		}
		t.key, t.verr = key, verr
		if verr != nil && t.Log != nil {
			t.Log.Error("admin roster does not verify; roster writes and administrator trust decisions are refused",
				"code", "admin_roster_unverified", "version", latest.Version, "error", verr.Error())
		}
	}
	if t.verr != nil {
		t.refused.Add(1)
		return fmt.Errorf("%w: %w", ErrUnverified, t.verr)
	}
	return nil
}

// verify replays the stored chain. A verification failure is returned as verr; a database failure as dberr.
func (t *Trust) verify(ctx context.Context, q *db.Queries) (verr, dberr error) {
	rows, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		return nil, err
	}
	envs := make([]policy.Envelope, 0, len(rows))
	for _, row := range rows {
		env, err := policy.DecodeEnvelope(row.Envelope)
		if err != nil {
			return fmt.Errorf("stored version %d: %w", row.Version, err), nil
		}
		envs = append(envs, env)
	}
	if len(envs) == 0 {
		return nil, nil
	}
	pin := t.Pin
	if pin == "" {
		pin = rows[0].Hash
	}
	if _, err := t.V.ResolveRoster(pin, envs); err != nil {
		return fmt.Errorf("stored roster does not verify against the pinned genesis: %w", err), nil
	}
	return nil, nil
}

// TrustedPins returns the signer pins that trust decisions use: the candidates that pass Pins. It refuses with
// ErrUnverified while the stored roster does not verify.
func (t *Trust) TrustedPins(ctx context.Context, q *db.Queries) ([]policy.SignerChain, error) {
	if err := t.Check(ctx, q); err != nil {
		return nil, err
	}
	ids, err := Candidates(ctx, q)
	if err != nil {
		return nil, err
	}
	pins, _, err := Pins(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	// H-7: a pin is trusted only when the active chain root is the root the verified roster names for that user. A
	// Passkey later added or a root reset does not inherit the roster entry.
	latest, err := q.GetLatestAdminRosterVersion(ctx)
	if store.IsNoRows(err) {
		return pins, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := decodeRoster(latest.Envelope)
	if err != nil {
		return nil, err
	}
	return rootMatchedPins(pins, doc), nil
}

// rootMatchedPins keeps the pins whose root is the root the roster names for that user (H-7). A pin for a user the roster
// does not name, or whose root differs from the named one, is dropped.
func rootMatchedPins(pins []policy.SignerChain, doc policy.AdminRoster) []policy.SignerChain {
	named := map[string]string{}
	for _, a := range doc.Admins {
		named[a.UserID] = a.RootKeyID
	}
	out := make([]policy.SignerChain, 0, len(pins))
	for _, p := range pins {
		if named[p.UserID] == p.RootKeyID {
			out = append(out, p)
		}
	}
	return out
}

// TrustedAdmins returns the users the verified roster trusts as administrators: the candidates whose pins pass Pins. It
// fails closed: while the stored roster does not verify the set is empty, so no administrator grant is computed. A
// database error is returned.
func (t *Trust) TrustedAdmins(ctx context.Context, q *db.Queries) (map[uuid.UUID]bool, error) {
	pins, err := t.TrustedPins(ctx, q)
	if errors.Is(err, ErrUnverified) {
		return map[uuid.UUID]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]bool, len(pins))
	for _, p := range pins {
		id, err := uuid.Parse(p.UserID)
		if err != nil {
			return nil, fmt.Errorf("trusted administrator id: %w", err)
		}
		out[id] = true
	}
	return out, nil
}
