-- +goose Up
-- T-B2 (PROTOCOL.md 12.1a, "Contract additions for the dashboard"): machine settings, relay health,
-- the account ledger, policy history, mount preferences, session activity, account removals and chain
-- generations for a chain reset.

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal'));

-- hsulabd auto-update switch (rev. 4), on by default. Delivered to the daemon as MachineSettings.
ALTER TABLE machines ADD COLUMN auto_update boolean NOT NULL DEFAULT true;

-- Last time the relay sent a presence batch to connect-api. Drives relayHealthy.
CREATE TABLE relay_heartbeat (
    id      smallint PRIMARY KEY CHECK (id = 1),
    seen_at timestamptz NOT NULL
);

-- Account ledger as reported by the daemon (shared-server mode).
ALTER TABLE machine_local_accounts ADD COLUMN groups text[] NOT NULL DEFAULT '{}';
ALTER TABLE machine_local_accounts ADD COLUMN home_bytes bigint CHECK (home_bytes IS NULL OR home_bytes >= 0);
ALTER TABLE machine_local_accounts ADD COLUMN reported_at timestamptz;

-- Every accepted policy version of a machine (簽署紀錄). Stored, never produced here.
CREATE TABLE machine_policy_versions (
    machine_id          uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    version             bigint NOT NULL CHECK (version > 0),
    head_hash           text NOT NULL,
    signer_key_id       text NOT NULL CHECK (signer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    uploaded_by_user_id uuid NOT NULL,
    envelope            bytea NOT NULL,
    issued_at           timestamptz NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (machine_id, version)
);

-- Per-person mount preference for a service (D10). Absent means mounted.
CREATE TABLE user_service_mounts (
    user_id    uuid NOT NULL,
    machine_id uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    service    text NOT NULL CHECK (service ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    enabled    boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, machine_id, service)
);

-- Sessions reported by the relay when a data stream ends (activity, 30 days).
CREATE TABLE machine_sessions (
    id            uuid PRIMARY KEY,
    machine_id    uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    user_id       uuid,
    device_key_id text CHECK (device_key_id IS NULL OR device_key_id ~ '^sha256:[0-9a-f]{64}$'),
    grant_id      text,
    kind          text NOT NULL CHECK (kind IN ('SSH', 'FORWARD', 'ROUTE')),
    service       text CHECK (service IS NULL OR char_length(service) <= 64),
    started_at    timestamptz NOT NULL,
    ended_at      timestamptz,
    bytes_in      bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out     bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    reported_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_sessions_machine_idx ON machine_sessions (machine_id, started_at DESC, id);

-- Account removal documents already accepted. A document ID is single use.
CREATE TABLE machine_account_removals (
    -- SHA-256 (lowercase hex) of the removal document's payload bytes: the document's single-use ID.
    document_hash      text PRIMARY KEY CHECK (document_hash ~ '^[0-9a-f]{64}$'),
    machine_id          uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    uploaded_by_user_id uuid NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- A chain reset starts a new generation. Only the newest generation is the live chain.
ALTER TABLE user_device_keys ADD COLUMN chain_generation integer NOT NULL DEFAULT 0 CHECK (chain_generation >= 0);
ALTER TABLE user_device_keys DROP CONSTRAINT user_device_keys_user_id_chain_seq_key;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_chain_position_key UNIQUE (user_id, chain_generation, chain_seq);

-- +goose Down
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_chain_position_key;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_user_id_chain_seq_key UNIQUE (user_id, chain_seq);
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS chain_generation;
DROP TABLE IF EXISTS machine_account_removals;
DROP TABLE IF EXISTS machine_sessions;
DROP TABLE IF EXISTS user_service_mounts;
DROP TABLE IF EXISTS machine_policy_versions;
ALTER TABLE machine_local_accounts DROP COLUMN IF EXISTS reported_at;
ALTER TABLE machine_local_accounts DROP COLUMN IF EXISTS home_bytes;
ALTER TABLE machine_local_accounts DROP COLUMN IF EXISTS groups;
DROP TABLE IF EXISTS relay_heartbeat;
ALTER TABLE machines DROP COLUMN IF EXISTS auto_update;
ALTER TABLE feed_items DROP CONSTRAINT IF EXISTS feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction'));
