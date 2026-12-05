-- +goose Up
-- A reset may root the new generation in a key of the chain it replaces (the dashboard's 重設簽署 with the same
-- Passkey). Production 2026-12-06: credential_id was unique across every row, revoked ones included, so that insert
-- failed with a 500. Uniqueness now holds among live keys only. The old row of a key carried into the new
-- generation is closed with carried_over = true: it was never announced as revoked, so daemons keep trusting it.
ALTER TABLE user_device_keys DROP CONSTRAINT user_device_keys_credential_id_key;
CREATE UNIQUE INDEX user_device_keys_live_credential_key ON user_device_keys (credential_id)
    WHERE revoked_at IS NULL AND credential_id IS NOT NULL;
ALTER TABLE user_device_keys ADD COLUMN carried_over boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS carried_over;
DROP INDEX IF EXISTS user_device_keys_live_credential_key;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_credential_id_key UNIQUE (credential_id);
