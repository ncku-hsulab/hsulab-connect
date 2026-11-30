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
