-- +goose Up
-- One access-change model (PROTOCOL.md 12.15). Every reduction of access is one row of access_changes and one feed item
-- of kind access_change, written by internal/accesschange. The reductions that were fed as "revocation" and "reduction"
-- items, and the snapshot rows that replayed them, are now this one table.
-- The reductions in force when this migration runs are copied into access_changes by one INSERT ... SELECT (owner approved,
-- 2026-12-09), so the relay replays them from the snapshot after the cut-over. Then the old revocation and reduction feed
-- items are deleted, and the revocation_unsigned_reason column is dropped (the change row keeps the reason).

CREATE TABLE access_changes (
    id            uuid PRIMARY KEY,
    feed_seq      bigint NOT NULL UNIQUE,
    kind          text NOT NULL CHECK (kind IN ('device_key', 'session_key', 'grant_revoked', 'grant_expired', 'user_disabled', 'machine_removed', 'disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')),
    -- NULL for the global kinds (device and session keys, disabled users). Every other kind names its machine.
    machine_id    uuid,
    user_id       uuid,
    grant_id      uuid,
    key_id        text CHECK (char_length(key_id) <= 200),
    target        text NOT NULL DEFAULT '' CHECK (char_length(target) <= 256),
    reason        text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 64),
    chain_seq     integer CHECK (chain_seq >= 0),
    head_hash     text CHECK (char_length(head_hash) <= 200),
    envelope      bytea,
    actor_user_id uuid,
    server_time   timestamptz NOT NULL,
    -- A policy reduction is cleared by a signed policy version issued after it; a user_disabled row by re-enabling the user.
    cleared_at    timestamptz,
    CHECK (cleared_at IS NULL OR cleared_at >= server_time),
    CHECK (envelope IS NULL OR kind = 'device_key'),
    CHECK (kind NOT IN ('device_key', 'session_key') OR key_id IS NOT NULL),
    CHECK (kind NOT IN ('grant_revoked', 'grant_expired') OR (grant_id IS NOT NULL AND machine_id IS NOT NULL)),
    CHECK (kind <> 'user_disabled' OR user_id IS NOT NULL),
    CHECK (kind NOT IN ('device_key', 'session_key', 'user_disabled') OR machine_id IS NULL),
    CHECK (kind IN ('device_key', 'session_key', 'user_disabled') OR machine_id IS NOT NULL)
);
CREATE INDEX access_changes_machine_active_idx ON access_changes (machine_id) WHERE cleared_at IS NULL;
-- A grant expires once: the expiry job records it and the partial unique index keeps repeated runs from recording it again.
CREATE UNIQUE INDEX access_changes_grant_expired_once ON access_changes (grant_id) WHERE kind = 'grant_expired';

-- The backfill. Each source is what the old snapshot replayed (or, for session and terminal keys, what only the feed carried):
--   - machine_reductions: every row, with its own ID, feed seq and cleared time;
--   - revoked device keys (not carried over): the chain position and the head at it, read from the link at position
--     revoked_at_chain_seq - 1 of the same generation (the head is the base64url SHA-256 of that link's payload bytes).
--     A key revoked without a chain position (a 'legacy' or 'directory' revocation, or no link at that position) is
--     kept, with no position and no head: every revocation in force is copied, none is lost with its feed item;
--   - revoked grants; disabled directory users;
--   - session and terminal keys that are revoked and not yet expired: their revocation feed item, at its own feed seq.
-- Rows without a feed seq of their own take the next feed seqs, in the order the changes happened: the sources are
-- counted in server-time order, and row k without a seq gets base + k, where base is one nextval(); the sequence is moved
-- past the last one afterwards. (A nextval() in the target list beside an ORDER BY would run before the sort.)
INSERT INTO access_changes (
    id, feed_seq, kind, machine_id, user_id, grant_id, key_id, target, reason,
    chain_seq, head_hash, envelope, actor_user_id, server_time, cleared_at
)
SELECT COALESCE(src.id, gen_random_uuid()),
       COALESCE(src.feed_seq, base.seq + src.k),
       src.kind, src.machine_id, src.user_id, src.grant_id, src.key_id, src.target, src.reason,
       src.chain_seq, src.head_hash, src.envelope, src.actor_user_id, src.server_time, src.cleared_at
FROM (SELECT all_src.*,
             count(*) FILTER (WHERE all_src.feed_seq IS NULL)
                 OVER (ORDER BY all_src.server_time ROWS UNBOUNDED PRECEDING) AS k
      FROM (
    SELECT r.id, r.feed_seq, r.kind, r.machine_id, NULL::uuid AS user_id, NULL::uuid AS grant_id, NULL::text AS key_id,
           r.target, ''::text AS reason, NULL::integer AS chain_seq, NULL::text AS head_hash, NULL::bytea AS envelope,
           r.actor_user_id, r.server_time, r.cleared_at
    FROM machine_reductions r
    UNION ALL
    SELECT NULL, NULL, 'device_key', NULL, NULL, NULL, 'sha256:' || encode(sha256(k.public_key), 'hex'),
           '', COALESCE(k.revocation_unsigned_reason, ''), k.revoked_at_chain_seq,
           rtrim(translate(encode(sha256(decode(
               rpad(translate(convert_from(prev.link_envelope, 'UTF8')::jsonb ->> 'payload', '-_', '+/'),
                    ((char_length(convert_from(prev.link_envelope, 'UTF8')::jsonb ->> 'payload') + 3) / 4) * 4, '='),
               'base64')), 'base64'), '+/', '-_'), '='),
           k.revocation_envelope, NULL, date_trunc('second', k.revoked_at), NULL
    FROM user_device_keys k
    LEFT JOIN user_device_keys prev ON prev.user_id = k.user_id AND prev.chain_generation = k.chain_generation
        AND prev.chain_seq = k.revoked_at_chain_seq - 1 AND prev.link_envelope IS NOT NULL
    WHERE k.revoked_at IS NOT NULL AND NOT k.carried_over
    UNION ALL
    SELECT NULL, NULL, 'grant_revoked', g.machine_id, NULL, g.id, NULL, '', '', NULL, NULL, NULL,
           g.revoked_by_id, date_trunc('second', g.revoked_at), NULL
    FROM machine_grants g
    WHERE g.revoked_at IS NOT NULL
    UNION ALL
    SELECT NULL, NULL, 'user_disabled', NULL, u.id, NULL, NULL, '', '', NULL, NULL, NULL,
           NULL, date_trunc('second', u.updated_at), NULL
    FROM directory_users u
    WHERE u.status = 'DISABLED'
    UNION ALL
    SELECT * FROM (
        SELECT DISTINCT ON (f.payload ->> 'keyId')
               NULL::uuid, f.seq, 'session_key', NULL::uuid, NULL::uuid, NULL::uuid, f.payload ->> 'keyId', '',
               COALESCE(f.payload ->> 'reason', ''), (f.payload ->> 'revokedAtChainSeq')::integer,
               f.payload ->> 'revokedAtHeadHash', NULL::bytea, NULL::uuid, date_trunc('second', f.created_at),
               NULL::timestamptz
        FROM feed_items f
        WHERE f.kind = 'revocation' AND f.payload ->> 'revocationKind' = 'device_key'
          AND f.payload ->> 'keyId' IN (
              SELECT key_id FROM session_keys WHERE revoked_at IS NOT NULL AND expires_at > now()
              UNION
              SELECT key_id FROM terminal_keys WHERE revoked_at IS NOT NULL AND expires_at > now()
          )
        ORDER BY f.payload ->> 'keyId', f.seq
    ) s
) all_src
) src
CROSS JOIN (SELECT nextval(pg_get_serial_sequence('feed_items', 'seq')) - 1 AS seq) base;
SELECT setval(pg_get_serial_sequence('feed_items', 'seq'), max(feed_seq))
FROM access_changes
HAVING max(feed_seq) > pg_sequence_last_value(pg_get_serial_sequence('feed_items', 'seq')::regclass);

DELETE FROM feed_items WHERE kind IN ('revocation', 'reduction');
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'access_change', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));

DROP TABLE machine_reductions;

ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_documented;
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_envelope_only_when_revoked;
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revocation_unsigned_reason;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_envelope_only_when_revoked CHECK (
    revoked_at IS NOT NULL OR revocation_envelope IS NULL
);

-- +goose Down
-- The rows of access_changes and the reduction history are not restored. The schema is, so that the migration is reversible.
DELETE FROM feed_items WHERE kind = 'access_change';
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));

ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_envelope_only_when_revoked;
ALTER TABLE user_device_keys
    ADD COLUMN revocation_unsigned_reason text CHECK (revocation_unsigned_reason IN ('legacy', 'directory', 'reset', 'carried'));
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_documented CHECK (
    revoked_at IS NULL OR revocation_envelope IS NOT NULL OR revocation_unsigned_reason IS NOT NULL
);
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_envelope_only_when_revoked CHECK (
    revoked_at IS NOT NULL OR (revocation_envelope IS NULL AND revocation_unsigned_reason IS NULL)
);

CREATE TABLE machine_reductions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id     uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    kind           text NOT NULL CHECK (kind IN ('disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')),
    target         text NOT NULL DEFAULT '' CHECK (char_length(target) <= 256),
    actor_user_id  uuid NOT NULL,
    server_time    timestamptz NOT NULL DEFAULT now(),
    feed_seq       bigint NOT NULL,
    cleared_at     timestamptz,
    CHECK (cleared_at IS NULL OR cleared_at >= server_time)
);
CREATE INDEX machine_reductions_active_idx ON machine_reductions (machine_id) WHERE cleared_at IS NULL;

DROP TABLE IF EXISTS access_changes;
