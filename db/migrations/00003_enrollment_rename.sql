-- +goose Up
-- S1 follow-ups approved by the main agent (PROTOCOL.md section 12.1, "S5 follow-ups"):
--  * method A enrollment (device code on the machine, no bearer token at creation),
--  * machine rename with a 30-day alias and a feed item (D9).

ALTER TABLE machine_enrollments ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE machine_enrollments ADD COLUMN method text NOT NULL DEFAULT 'B' CHECK (method IN ('A', 'B'));
-- SHA-256 (hex) of the per-enrollment poll secret returned at creation. Method A polls with it.
ALTER TABLE machine_enrollments ADD COLUMN poll_hash text CHECK (poll_hash ~ '^[0-9a-f]{64}$');
-- X25519 static key of the machine for Noise (Q4). Stored for the genesis, not used by the API.
ALTER TABLE machine_enrollments ADD COLUMN noise_key bytea CHECK (noise_key IS NULL OR octet_length(noise_key) = 32);
ALTER TABLE machine_enrollments ADD COLUMN approved_by_user_id uuid;
ALTER TABLE machine_enrollments ADD COLUMN genesis_policy bytea;
ALTER TABLE machine_enrollments ADD COLUMN signer_chain_fingerprint text;

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed'));

-- Former machine names, kept 30 days so that links and configs using them still resolve.
CREATE TABLE machine_aliases (
    old_name    text PRIMARY KEY CHECK (old_name ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    renamed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_aliases_renamed_idx ON machine_aliases (renamed_at);

-- +goose Down
DROP TABLE IF EXISTS machine_aliases;
ALTER TABLE feed_items DROP CONSTRAINT IF EXISTS feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice'));
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS signer_chain_fingerprint;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS genesis_policy;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS approved_by_user_id;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS noise_key;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS poll_hash;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS method;
