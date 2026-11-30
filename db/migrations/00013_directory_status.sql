-- +goose Up
-- The daemon's latest directory_status report (PROTOCOL.md 12.1a, T-B6 addendum): whether it trusts the Portal
-- directory signing kid. An untrusted kid means the machine needs a Portal key re-pin (needsPortalKeyRepin).
ALTER TABLE machines
    ADD COLUMN directory_trusted boolean NOT NULL DEFAULT true,
    ADD COLUMN directory_kid     text;

-- +goose Down
ALTER TABLE machines
    DROP COLUMN IF EXISTS directory_kid,
    DROP COLUMN IF EXISTS directory_trusted;
