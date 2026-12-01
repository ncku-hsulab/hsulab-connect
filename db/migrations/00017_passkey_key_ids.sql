-- +goose Up
-- Passkeys that may root a device chain (PROTOCOL.md 12.1a, B). Portal's P1 users[].passkeyKeyIds: each entry is
-- sha256:<hex SHA-256 of the COSE_Key bytes> for a signing-capable passkey (ES256 or EdDSA). The default is an
-- empty list, so until Portal sends the field, no passkey is accepted as a chain root (fail closed).
ALTER TABLE directory_users ADD COLUMN passkey_key_ids text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE directory_users DROP COLUMN IF EXISTS passkey_key_ids;
