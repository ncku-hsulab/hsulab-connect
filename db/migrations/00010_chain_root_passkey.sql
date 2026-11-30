-- +goose Up
-- Chain root on first sign-in (PROTOCOL.md 12.1, user decision 2026-11-30). Portal's flag per directory
-- user (P1 users[].hasPasskey). The default is true: until Portal sends the field, a user counts as having
-- a passkey, so the first-use root is refused. That fails safe.
ALTER TABLE directory_users ADD COLUMN has_passkey boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE directory_users DROP COLUMN IF EXISTS has_passkey;
