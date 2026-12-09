package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/pressly/goose/v3"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/chainentry"
)

// goMigrations are the migrations written in Go, next to the SQL files of db/migrations. Goose orders both by
// version. They are data fixes that need the signed-document code (canonical JSON), which SQL does not have.
func goMigrations() []*goose.Migration {
	return []*goose.Migration{
		goose.NewGoMigration(46, &goose.GoFunc{RunTx: flattenChainEntries}, nil),
	}
}

// envelopeColumns hold one signed envelope whose chain proofs may carry links with nested proofs (00046).
var envelopeColumns = []struct{ table, key, column string }{
	{"machines", "id::text", "policy_envelope"},
	{"machine_policy_versions", "machine_id::text || '/' || version::text", "envelope"},
	{"machine_enrollments", "id::text", "genesis_policy"},
	{"access_changes", "id::text", "envelope"},
	{"user_device_keys", "id::text", "revocation_envelope"},
}

// flattenChainEntries is migration 00046 (PROTOCOL.md 12.1a, "Chain entries"). Every stored chain entry becomes its
// payload and signatures only, and every stored envelope's chain proofs hold such entries. Before, a MACHINE entry
// kept the chain proof its approval arrived with, and clients re-sent stored entries with those proofs, so each
// enrollment doubled the next one. Signatures cover the payloads only, so every row verifies exactly as before; the
// heads, the positions and the documents do not change. A check then keeps chain proofs out of the entries.
func flattenChainEntries(ctx context.Context, tx *sql.Tx) error {
	if err := rewriteColumn(ctx, tx, "user_device_keys", "id::text", "link_envelope", chainentry.Entry); err != nil {
		return err
	}
	for _, c := range envelopeColumns {
		if err := rewriteColumn(ctx, tx, c.table, c.key, c.column, func(env policy.Envelope) ([]byte, error) {
			return chainentry.FlattenProofs(env).Canonical()
		}); err != nil {
			return err
		}
	}
	if err := flattenPendingChains(ctx, tx); err != nil {
		return err
	}
	// A stored entry never holds a chain proof again. The payload and the signature values are base64url and the
	// key IDs hex, so the member name "chains" appears in the bytes only as a member of the envelope.
	_, err := tx.ExecContext(ctx, `ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_link_entry
		CHECK (link_envelope IS NULL OR position('"chains"'::bytea IN link_envelope) = 0)`)
	return err
}

// rewriteColumn rewrites the envelopes of one column that carry a chain proof, row by row.
func rewriteColumn(ctx context.Context, tx *sql.Tx, table, key, column string, rewrite func(policy.Envelope) ([]byte, error)) error {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT %s, %s FROM %s WHERE position('"chains"'::bytea IN %s) > 0`,
		key, column, table, column))
	if err != nil {
		return fmt.Errorf("00046 %s.%s: %w", table, column, err)
	}
	type update struct {
		key string
		raw []byte
	}
	var updates []update
	for rows.Next() {
		var k string
		var raw []byte
		if err := rows.Scan(&k, &raw); err != nil {
			_ = rows.Close()
			return fmt.Errorf("00046 %s.%s: %w", table, column, err)
		}
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("00046 %s.%s %s: %w", table, column, k, err)
		}
		out, err := rewrite(env)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("00046 %s.%s %s: %w", table, column, k, err)
		}
		updates = append(updates, update{k, out})
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range updates {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2`, table, column, key), u.raw, u.key); err != nil {
			return fmt.Errorf("00046 %s.%s %s: %w", table, column, u.key, err)
		}
	}
	return nil
}

// flattenPendingChains flattens the chain proofs of signed requests (pending_decisions.outcome.chains, a list of proofs).
func flattenPendingChains(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id::text, outcome->'chains' FROM pending_decisions WHERE outcome ? 'chains'`)
	if err != nil {
		return fmt.Errorf("00046 pending_decisions: %w", err)
	}
	type update struct {
		id  string
		raw []byte
	}
	var updates []update
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return err
		}
		var chains []policy.ChainProof
		if err := json.Unmarshal(raw, &chains); err != nil {
			_ = rows.Close()
			return fmt.Errorf("00046 pending_decisions %s: %w", id, err)
		}
		flat := chainentry.FlattenProofs(policy.Envelope{Chains: chains}).Chains
		out, err := json.Marshal(flat)
		if err != nil {
			_ = rows.Close()
			return err
		}
		updates = append(updates, update{id, out})
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range updates {
		if _, err := tx.ExecContext(ctx, `UPDATE pending_decisions SET outcome = jsonb_set(outcome, '{chains}', $1::jsonb) WHERE id::text = $2`, u.raw, u.id); err != nil {
			return fmt.Errorf("00046 pending_decisions %s: %w", u.id, err)
		}
	}
	return nil
}
