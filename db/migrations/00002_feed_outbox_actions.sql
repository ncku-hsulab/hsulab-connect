-- +goose Up
-- S1 contract change (main agent review): one global feed for the connect-api to relay internal
-- API (PROTOCOL.md section 7), a durable outbox for Portal bridge calls (P3 notify, P5 machine
-- events), one-time action tokens (D4 push deny), chain link envelopes for the head hash, and
-- the D12 publicRoute flag. machine_revocations is replaced by feed_items (kind 'revocation').
-- Nothing is live yet, so no data is migrated.

DROP TABLE IF EXISTS machine_revocations;

CREATE TABLE feed_items (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice')),
    -- No foreign key: revocation items for a removed machine (machine_removed) must survive its deletion.
    machine_id  uuid,
    payload     jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX feed_items_machine_seq_idx ON feed_items (machine_id, seq) WHERE machine_id IS NOT NULL;
CREATE INDEX feed_items_created_idx ON feed_items (created_at);

-- Durable outbox for Portal bridge calls. The id is the idempotent event ID (P3 dedupes for 24 h).
CREATE TABLE bridge_outbox (
    id              text PRIMARY KEY CHECK (char_length(id) BETWEEN 1 AND 200),
    channel         text NOT NULL CHECK (channel IN ('notify', 'machine_event')),
    machine_id      uuid,
    payload         jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    done_at         timestamptz
);
CREATE INDEX bridge_outbox_due_idx ON bridge_outbox (channel, next_attempt_at) WHERE done_at IS NULL;
CREATE INDEX bridge_outbox_done_idx ON bridge_outbox (done_at) WHERE done_at IS NOT NULL;

-- One-time deny tokens for push actions (D4). Only the token ID (jti) is stored.
CREATE TABLE action_tokens (
    jti               text PRIMARY KEY CHECK (char_length(jti) BETWEEN 16 AND 128),
    request_id        uuid NOT NULL REFERENCES machine_access_requests (id) ON DELETE CASCADE,
    recipient_user_id uuid NOT NULL,
    action            text NOT NULL CHECK (action = 'deny'),
    expires_at        timestamptz NOT NULL,
    consumed_at       timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX action_tokens_expires_idx ON action_tokens (expires_at);

-- The signed link document of each chain entry; the next link's prevHash is its payload hash.
ALTER TABLE user_device_keys ADD COLUMN link_envelope bytea;

ALTER TABLE machine_services ADD COLUMN public_route boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE machine_services DROP COLUMN IF EXISTS public_route;
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS link_envelope;
DROP TABLE IF EXISTS action_tokens;
DROP TABLE IF EXISTS bridge_outbox;
DROP TABLE IF EXISTS feed_items;
CREATE TABLE machine_revocations (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    grant_id    uuid,
    kind        text NOT NULL CHECK (kind IN ('grant', 'device_key', 'user_disabled', 'machine_removed')),
    subject_id  uuid,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_revocations_machine_seq_idx ON machine_revocations (machine_id, seq);
CREATE INDEX machine_revocations_created_idx ON machine_revocations (created_at);
