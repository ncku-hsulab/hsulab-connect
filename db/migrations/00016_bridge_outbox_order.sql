-- +goose Up
-- Delivery order of the bridge outbox. Events queued in one transaction share created_at, so the order was not
-- defined. A reset queues connect.chain_reset before connect.chain_created of the new root, and Portal needs that
-- order. seq is a monotonic identity, so the dispatcher sends events in the order they were queued.
ALTER TABLE bridge_outbox ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;
CREATE INDEX bridge_outbox_seq_idx ON bridge_outbox (channel, seq) WHERE done_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS bridge_outbox_seq_idx;
ALTER TABLE bridge_outbox DROP COLUMN IF EXISTS seq;
