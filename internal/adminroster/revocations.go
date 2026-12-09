package adminroster

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// KeyRecord is one revoked device or Passkey key of a chain, read from Connect's rows. Positions and envelopes are never
// taken from a client: the roster's revokedSigners entries and the relay's revocations are built from these records.
type KeyRecord struct {
	UserID uuid.UUID
	KeyID  string
	// ChainSeq and HeadHash are the chain position of the revocation (the length, and the head at that length).
	ChainSeq uint64
	HeadHash string
	// Envelope is the canonical hsulab.key-revocation/1 envelope. Nil when the revocation is unsigned.
	Envelope []byte
	// Unsigned is the reason an unsigned revocation has no envelope (legacy, directory, reset). Empty when signed.
	Unsigned string
	// RowID is the revoked key's row, which a signed document is attached to.
	RowID uuid.UUID
	// RootKeyID is the chain root of the revoked key's generation, and Links the chain proof of that generation (every
	// row's link envelope, in chain order). An administrator signs the document with these as its chain proof (C-1).
	RootKeyID string
	Links     []policy.Envelope
}

// LoadRevokedKeys returns every revoked key of every chain (carried-over rows are not revocations), in user and chain order.
// A revocation's position is a position of its own chain generation: after a chain reset the old generation's rows stay
// in the table, so the head is read from the rows of the revoked key's generation, never from the newest one (C-1).
func LoadRevokedKeys(ctx context.Context, q *db.Queries) ([]KeyRecord, error) {
	rows, err := q.ListRevokedDeviceKeys(ctx)
	if err != nil {
		return nil, err
	}
	type chainKey struct {
		user       uuid.UUID
		generation int32
	}
	chains := map[chainKey][]db.UserDeviceKey{}
	out := make([]KeyRecord, 0, len(rows))
	for _, k := range rows {
		ck := chainKey{user: k.UserID, generation: k.ChainGeneration}
		chain, ok := chains[ck]
		if !ok {
			all, err := q.ListDeviceKeysForUserAllGenerations(ctx, k.UserID)
			if err != nil {
				return nil, err
			}
			for _, r := range all {
				if r.ChainGeneration == k.ChainGeneration {
					chain = append(chain, r)
				}
			}
			chains[ck] = chain
		}
		seq := k.RevokedAtChainSeq.Int32
		head, err := devicechain.HeadAtChainSeq(chain, seq)
		if err != nil {
			return nil, err
		}
		root, ok := chainRoot(chain)
		if !ok {
			return nil, errors.New("a revoked key's generation has no root")
		}
		links := make([]policy.Envelope, 0, len(chain))
		for _, r := range chain {
			env, err := policy.DecodeEnvelope(r.LinkEnvelope)
			if err != nil {
				return nil, err
			}
			links = append(links, env)
		}
		out = append(out, KeyRecord{
			UserID: k.UserID, KeyID: policy.KeyIDFor(k.PublicKey), ChainSeq: uint64(seq), //nolint:gosec // chain positions are small counters
			HeadHash: head, Envelope: k.RevocationEnvelope, Unsigned: k.RevocationUnsignedReason.String,
			RowID: k.ID, RootKeyID: root, Links: links,
		})
	}
	return out, nil
}

// decodeRoster returns the administrator roster document of one stored envelope.
func decodeRoster(raw []byte) (policy.AdminRoster, error) {
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return policy.AdminRoster{}, err
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return policy.AdminRoster{}, err
	}
	var doc policy.AdminRoster
	if err := json.Unmarshal(payload, &doc); err != nil {
		return policy.AdminRoster{}, err
	}
	return doc, nil
}

// AdminHistory returns the users who are or were administrators: every administrator of every stored version.
func AdminHistory(ctx context.Context, q *db.Queries) (map[string]bool, error) {
	rows, err := q.ListAdminRosterVersions(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, row := range rows {
		doc, err := decodeRoster(row.Envelope)
		if err != nil {
			return nil, err
		}
		for _, a := range doc.Admins {
			out[a.UserID] = true
		}
	}
	return out, nil
}

// adminKeyEntries returns a roster revokedSigners entry for every revoked key of a user in history.
func adminKeyEntries(history map[string]bool, records []KeyRecord) []policy.RevokedSigner {
	var out []policy.RevokedSigner
	for _, r := range records {
		if !history[r.UserID.String()] {
			continue
		}
		out = append(out, policy.RevokedSigner{
			UserID: r.UserID.String(), KeyID: r.KeyID, RevokedAtChainSeq: r.ChainSeq, RevokedAtHeadHash: r.HeadHash,
		})
	}
	return out
}

// RevokedSignersFor returns the revokedSigners of the next roster version: the previous version's entries, kept verbatim
// (the list is cumulative), plus every revoked key of an administrator in history. Sorted by key ID, as the protocol
// requires.
func RevokedSignersFor(previous []policy.RevokedSigner, history map[string]bool, records []KeyRecord) []policy.RevokedSigner {
	byKey := map[string]policy.RevokedSigner{}
	for _, e := range previous {
		byKey[e.KeyID] = e
	}
	for _, e := range adminKeyEntries(history, records) {
		if _, ok := byKey[e.KeyID]; !ok {
			byKey[e.KeyID] = e
		}
	}
	out := make([]policy.RevokedSigner, 0, len(byKey))
	for _, e := range byKey {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b policy.RevokedSigner) int { return compareKeyIDs(a.KeyID, b.KeyID) })
	return out
}

// PendingRevokedSigners returns the revoked keys of administrators in history that the current version does not list yet.
// An administrator must sign a new version to add them.
func PendingRevokedSigners(current []policy.RevokedSigner, history map[string]bool, records []KeyRecord) []policy.RevokedSigner {
	listed := map[string]bool{}
	for _, e := range current {
		listed[e.KeyID] = true
	}
	var out []policy.RevokedSigner
	for _, e := range adminKeyEntries(history, records) {
		if !listed[e.KeyID] {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b policy.RevokedSigner) int { return compareKeyIDs(a.KeyID, b.KeyID) })
	return out
}

func compareKeyIDs(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// chainRoot returns the key ID of the chain's root row (chain position 0), or false when the rows have none.
func chainRoot(rows []db.UserDeviceKey) (string, bool) {
	for _, k := range rows {
		if k.ChainSeq == 0 {
			return policy.KeyIDFor(k.PublicKey), true
		}
	}
	return "", false
}
