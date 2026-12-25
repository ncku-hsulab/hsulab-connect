-- +goose Up
-- The chain root of a member who removed that Passkey in Portal (P1 users[].retiredRootKeyId, PROTOCOL.md 12.35, rule 5).
-- It stays in passkey_key_ids, because the chain is still the member's, but it is not registered: it signs nothing new.
ALTER TABLE directory_users ADD COLUMN retired_root_key_id text;

-- +goose Down
ALTER TABLE directory_users DROP COLUMN retired_root_key_id;
