-- name: InsertFeedItem :one
INSERT INTO feed_items (kind, machine_id, payload)
VALUES (@kind, @machine_id, @payload)
RETURNING seq;

-- name: ListFeedItemsAfter :many
SELECT * FROM feed_items WHERE seq > @after_seq ORDER BY seq LIMIT @max_rows;

-- name: ListRevocationsForMachineAfter :many
SELECT * FROM feed_items
WHERE kind = 'revocation' AND machine_id = @machine_id AND seq > @after_seq
ORDER BY seq LIMIT @max_rows;

-- name: DeleteFeedItemsBefore :execrows
DELETE FROM feed_items WHERE created_at < @cutoff;

-- name: ListRevokedGrants :many
-- Revoked grants for the snapshot. Grant IDs are never reused and the relay does not track which policies still hold
-- a revoked grant, so every revoked grant stays current state.
SELECT id, machine_id FROM machine_grants WHERE revoked_at IS NOT NULL ORDER BY machine_id, id;

-- name: ListDisabledDirectoryUsers :many
SELECT id FROM directory_users WHERE status = 'DISABLED' ORDER BY id;
