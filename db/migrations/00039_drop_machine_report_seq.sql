-- +goose Up
-- The signed machine report sequence (hsulab.machine-report/1, migration 00035) is removed: reports are plain control frames
-- since protocol v0.15.0. Idempotency and ordering come from the relay's FIFO uplink and the idempotent report kinds
-- (docs/PROTOCOL.md 8.9). Old migrations are not edited.
ALTER TABLE machines DROP COLUMN IF EXISTS report_seq;

-- +goose Down
ALTER TABLE machines ADD COLUMN report_seq bigint NOT NULL DEFAULT 0 CHECK (report_seq >= 0);
