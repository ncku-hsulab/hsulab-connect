package accessview

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/ncku-hsulab/hsulab-connect/internal/adminset"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// View is one owner's AccessView as the relay reads it: the entries and a version that only grows.
type View struct {
	OwnerUserID string          `json:"ownerUserId"`
	Version     int64           `json:"version"`
	Entries     json.RawMessage `json:"entries"`
}

// Cache keeps computed views under the inputs version: the seq of the newest access_view hint (PROTOCOL.md 12.17). Any
// change to an input of any view appends a hint, so a view cached under the newest inputs version is current. The inputs
// version is also the view's version: feed seqs are never reused and retention keeps the newest hint, so it only grows.
type Cache struct {
	mu     sync.Mutex
	inputs int64
	views  map[uuid.UUID]json.RawMessage
}

// Views returns the views of owners. They are read in one repeatable-read transaction, so the inputs version and the
// state the views are computed from agree.
func (c *Cache) Views(ctx context.Context, st *store.Store, owners []uuid.UUID) ([]View, error) {
	tx, err := st.Pool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	inputs, err := q.AccessViewInputsVersion(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(owners))
	var missing []uuid.UUID
	c.mu.Lock()
	if c.views == nil || inputs > c.inputs {
		c.inputs, c.views = inputs, map[uuid.UUID]json.RawMessage{}
	}
	for _, owner := range owners {
		if raw, ok := c.views[owner]; ok && inputs == c.inputs {
			out = append(out, View{OwnerUserID: owner.String(), Version: inputs, Entries: raw})
		} else {
			missing = append(missing, owner)
		}
	}
	c.mu.Unlock()
	if len(missing) == 0 {
		return out, nil
	}
	admins, err := adminset.Trusted(ctx, q)
	if err != nil {
		return nil, err
	}
	computed := make(map[uuid.UUID]json.RawMessage, len(missing))
	for _, owner := range missing {
		entries, err := Compute(ctx, q, admins, owner)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(entries)
		if err != nil {
			return nil, err
		}
		computed[owner] = raw
		out = append(out, View{OwnerUserID: owner.String(), Version: inputs, Entries: raw})
	}
	// A view read from an older snapshot than the cache's is answered but not kept.
	c.mu.Lock()
	if c.inputs == inputs {
		for owner, raw := range computed {
			c.views[owner] = raw
		}
	}
	c.mu.Unlock()
	return out, nil
}
