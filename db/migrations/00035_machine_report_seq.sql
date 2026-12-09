-- +goose Up
-- The last accepted signed machine report sequence (hsulab.machine-report/1). A report is accepted only above it.
ALTER TABLE machines ADD COLUMN report_seq bigint NOT NULL DEFAULT 0 CHECK (report_seq >= 0);

-- +goose Down
ALTER TABLE machines DROP COLUMN IF EXISTS report_seq;
