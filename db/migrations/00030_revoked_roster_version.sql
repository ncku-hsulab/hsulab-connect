-- +goose Up
-- Positional revocation by roster version (PROTOCOL.md 3.5.6, protocol v0.8.0). A device key's revocation records the
-- administrator roster version that was current when it was revoked, in the same transaction. A key that was revoked
-- before any roster exists, and every row stored before this migration, is 0. A roster version signed after the
-- revocation is refused for that key; one signed before it still verifies (the verifier replays by position).
ALTER TABLE user_device_keys ADD COLUMN revoked_at_roster_version bigint NOT NULL DEFAULT 0 CHECK (revoked_at_roster_version >= 0);

-- +goose Down
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revoked_at_roster_version;
