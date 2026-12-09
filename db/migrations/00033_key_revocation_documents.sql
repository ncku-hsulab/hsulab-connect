-- +goose Up
-- Signed device-access revocations (hsulab.key-revocation/1, protocol v0.9). A new revocation is stored with its signed
-- envelope. A revocation with no envelope names why it has none: legacy (before signed documents), directory (the
-- directory disabled the user), reset (a chain reset ended the key), or carried (the key roots the new generation and
-- is not a revocation, see CarryDeviceKey). Roster positions are gone: the roster is self-contained (v0.9).
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revoked_at_roster_version;
ALTER TABLE user_device_keys
    ADD COLUMN revocation_envelope bytea,
    ADD COLUMN revocation_unsigned_reason text CHECK (revocation_unsigned_reason IN ('legacy', 'directory', 'reset', 'carried'));
UPDATE user_device_keys SET revocation_unsigned_reason = 'carried' WHERE revoked_at IS NOT NULL AND carried_over;
UPDATE user_device_keys SET revocation_unsigned_reason = 'legacy' WHERE revoked_at IS NOT NULL AND NOT carried_over AND revocation_envelope IS NULL;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_documented CHECK (
    revoked_at IS NULL OR revocation_envelope IS NOT NULL OR revocation_unsigned_reason IS NOT NULL
);
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_envelope_only_when_revoked CHECK (
    revoked_at IS NOT NULL OR (revocation_envelope IS NULL AND revocation_unsigned_reason IS NULL)
);

-- +goose Down
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_envelope_only_when_revoked;
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_documented;
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revocation_unsigned_reason;
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revocation_envelope;
ALTER TABLE user_device_keys ADD COLUMN revoked_at_roster_version bigint NOT NULL DEFAULT 0 CHECK (revoked_at_roster_version >= 0);
