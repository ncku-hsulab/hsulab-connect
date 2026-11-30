-- +goose Up
-- I1 integration (PROTOCOL.md 12.1 "S4 follow-ups", "S6 follow-ups"): machine Noise keys and host
-- keys on the machine row, applied policy state from PolicyResult, durable AccessView state per
-- owner, and the access_view feed kind.

-- X25519 static key of the machine, copied from the enrollment at approval (S6).
ALTER TABLE machines ADD COLUMN noise_key bytea CHECK (noise_key IS NULL OR octet_length(noise_key) = 32);
-- Signed host keys reported by the machine (hsulab.host-keys/1 payload) and when they arrived.
ALTER TABLE machines ADD COLUMN host_keys jsonb CHECK (host_keys IS NULL OR jsonb_typeof(host_keys) = 'object');
ALTER TABLE machines ADD COLUMN host_keys_at timestamptz;
-- Policy version the daemon reported as applied (PolicyResult ok=true).
ALTER TABLE machines ADD COLUMN applied_policy_version bigint CHECK (applied_policy_version >= 0);

-- Strictly increasing AccessView versions across replicas.
CREATE SEQUENCE access_view_version;

-- Latest AccessView per owner. The snapshot replays these rows; the feed carries each change.
CREATE TABLE access_view_state (
    owner_user_id uuid PRIMARY KEY,
    version       bigint NOT NULL,
    digest        text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    entries       jsonb NOT NULL CHECK (jsonb_typeof(entries) = 'array'),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view'));

-- +goose Down
ALTER TABLE feed_items DROP CONSTRAINT IF EXISTS feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed'));
DROP TABLE IF EXISTS access_view_state;
DROP SEQUENCE IF EXISTS access_view_version;
ALTER TABLE machines DROP COLUMN IF EXISTS applied_policy_version;
ALTER TABLE machines DROP COLUMN IF EXISTS host_keys_at;
ALTER TABLE machines DROP COLUMN IF EXISTS host_keys;
ALTER TABLE machines DROP COLUMN IF EXISTS noise_key;
