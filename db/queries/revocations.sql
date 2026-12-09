
-- name: InsertFeedItem :one
INSERT INTO feed_items (kind, machine_id, payload)
VALUES (@kind, @machine_id, @payload)
RETURNING seq;

-- name: ListFeedItemsAfter :many
SELECT * FROM feed_items WHERE seq > @after_seq ORDER BY seq LIMIT @max_rows;

-- name: DeleteFeedItemsBefore :execrows
-- The newest access_view hint is kept: its seq is the AccessView inputs version (PROTOCOL.md 12.17).
DELETE FROM feed_items f
WHERE f.created_at < @cutoff
  AND f.seq <> (SELECT COALESCE(MAX(h.seq), 0) FROM feed_items h WHERE h.kind = 'access_view');
