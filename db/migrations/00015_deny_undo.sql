-- +goose Up
-- Deny undo (PROTOCOL.md 12.1a, deny undo). A deny opens a 10 s window in which the decider can undo it. The
-- requester's denial notification waits in the outbox until the window ends (next_attempt_at = undo_until), so an
-- undo deletes it before it is sent. The previous pending state is recorded so the restore is exact.
ALTER TABLE machine_access_requests
    ADD COLUMN undo_until               timestamptz,
    ADD COLUMN undo_previous_status     text CHECK (undo_previous_status IN ('PENDING')),
    ADD COLUMN undo_previous_expires_at timestamptz,
    ADD COLUMN undone_at                timestamptz,
    ADD COLUMN undone_by_id             uuid,
    ADD COLUMN decision_final_at        timestamptz;

-- The final-decision job only looks at denials whose window has ended and that are not yet final.
CREATE INDEX machine_access_requests_denied_final_idx ON machine_access_requests (undo_until)
    WHERE status = 'DENIED' AND decision_final_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS machine_access_requests_denied_final_idx;
ALTER TABLE machine_access_requests
    DROP COLUMN IF EXISTS decision_final_at,
    DROP COLUMN IF EXISTS undone_by_id,
    DROP COLUMN IF EXISTS undone_at,
    DROP COLUMN IF EXISTS undo_previous_expires_at,
    DROP COLUMN IF EXISTS undo_previous_status,
    DROP COLUMN IF EXISTS undo_until;
