-- +goose Up
-- The daemon's latest sshd report (PROTOCOL.md 12.5): whether sshd listens, whether host keys exist, and which
-- of the would-be-mapped account names exist locally. Numbered 00024 because the connect-ux branch holds 00023.
ALTER TABLE machines ADD COLUMN sshd_status jsonb, ADD COLUMN sshd_status_at timestamptz;

-- +goose Down
ALTER TABLE machines DROP COLUMN sshd_status, DROP COLUMN sshd_status_at;
