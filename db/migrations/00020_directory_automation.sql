-- +goose Up
-- Automation test accounts (PROTOCOL.md 12.1, 2026-12-04). Portal's P1 users[].automation; absent is false. Uploads
-- signed by a chain key of such a user queue connect.automation_signed, and when the user leaves ACTIVE Connect
-- revokes every live key of its chain (D2).
ALTER TABLE directory_users ADD COLUMN automation boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE directory_users DROP COLUMN IF EXISTS automation;
