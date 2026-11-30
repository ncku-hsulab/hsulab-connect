-- +goose Up
-- T-B3 (PROTOCOL.md 12.1a, "Account removal delivery", "Shared-server account confirmation" and "Portal
-- stream-key rotation"): durable account removals with a result, shared-server account confirmations, and
-- the signed Portal key pin per machine.

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin'));

-- Removals are durable: queued until the machine reports a result, at most 24 h (the document's own
-- freshness window). removal_id is the signed single-use identifier.
ALTER TABLE machine_account_removals
    ADD COLUMN removal_id   uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'succeeded', 'failed')),
    ADD COLUMN expires_at   timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
    ADD COLUMN result_code  text,
    ADD COLUMN result_at    timestamptz;
ALTER TABLE machine_account_removals ALTER COLUMN removal_id DROP DEFAULT;
ALTER TABLE machine_account_removals ADD CONSTRAINT machine_account_removals_removal_id_key UNIQUE (removal_id);

-- A shared-server account the caller asked to create (I4 follow-ups). pending: waiting for the person's
-- approve call; approved: relayed to the daemon; created or failed: the daemon's result. Expired after two
-- minutes while not yet answered (computed on read).
CREATE TABLE machine_account_confirmations (
    id          uuid PRIMARY KEY,
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL,
    grant_id    text NOT NULL CHECK (char_length(grant_id) <= 64),
    account     text NOT NULL CHECK (account ~ '^[a-z_][a-z0-9_-]{0,31}$'),
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'created', 'failed')),
    result_code text,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    result_at   timestamptz
);
CREATE INDEX machine_account_confirmations_machine_idx ON machine_account_confirmations (machine_id, created_at DESC);

-- Machine links are unique per chain generation, so a reset-lock can link the same machine key again.
ALTER TABLE user_device_keys DROP CONSTRAINT user_device_keys_user_id_public_key_key;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_generation_public_key_key UNIQUE (user_id, chain_generation, public_key);

-- The newest accepted Portal key pin of a machine. issued_at never decreases (rollback is refused).
CREATE TABLE machine_portal_key_pins (
    machine_id          uuid PRIMARY KEY REFERENCES machines (id) ON DELETE CASCADE,
    issued_at           timestamptz NOT NULL,
    document            bytea NOT NULL,
    uploaded_by_user_id uuid NOT NULL,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS machine_portal_key_pins;
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_generation_public_key_key;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_user_id_public_key_key UNIQUE (user_id, public_key);
DROP TABLE IF EXISTS machine_account_confirmations;
ALTER TABLE machine_account_removals DROP CONSTRAINT IF EXISTS machine_account_removals_removal_id_key;
ALTER TABLE machine_account_removals
    DROP COLUMN IF EXISTS result_at,
    DROP COLUMN IF EXISTS result_code,
    DROP COLUMN IF EXISTS expires_at,
    DROP COLUMN IF EXISTS status,
    DROP COLUMN IF EXISTS removal_id;
ALTER TABLE feed_items DROP CONSTRAINT IF EXISTS feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal'));
