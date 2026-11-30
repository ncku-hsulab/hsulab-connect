-- name: InsertReduction :one
-- The ID and server time are chosen by the server before the feed item is appended, so the feed
-- payload carries the same values as the row.
INSERT INTO machine_reductions (id, machine_id, kind, target, actor_user_id, server_time, feed_seq)
VALUES (@id, @machine_id, @kind, @target, @actor_user_id, @server_time, @feed_seq)
RETURNING *;

-- name: ListActiveReductionsForMachine :many
SELECT * FROM machine_reductions
WHERE machine_id = @machine_id AND cleared_at IS NULL
ORDER BY server_time, id;

-- name: ListActiveReductions :many
-- Snapshot: every active reduction, with the feed seq it was announced at.
SELECT * FROM machine_reductions WHERE cleared_at IS NULL ORDER BY feed_seq;

-- name: ClearReductionsSignedBefore :many
-- A policy version issued at @issued_at clears every reduction that happened before it (12.1a).
UPDATE machine_reductions SET cleared_at = now()
WHERE machine_id = @machine_id AND cleared_at IS NULL AND server_time < @issued_at
RETURNING *;

-- name: DeleteRouteStateForMachine :exec
DELETE FROM machine_route_state WHERE machine_id = @machine_id;

-- name: InsertRouteState :exec
INSERT INTO machine_route_state (machine_id, route_id, health, reported_at)
VALUES (@machine_id, @route_id, @health, now());

-- name: ListRouteStateForMachine :many
SELECT * FROM machine_route_state WHERE machine_id = @machine_id ORDER BY route_id;

-- name: UpsertDirectoryProof :exec
INSERT INTO directory_proof (id, body, signature, kid, jwks, updated_at)
VALUES (1, @body, @signature, @kid, @jwks, now())
ON CONFLICT (id) DO UPDATE SET body = EXCLUDED.body, signature = EXCLUDED.signature,
    kid = EXCLUDED.kid, jwks = EXCLUDED.jwks, updated_at = now();

-- name: GetDirectoryProof :one
SELECT * FROM directory_proof WHERE id = 1;

-- name: ListActiveAdminUsers :many
-- Administrators for lab signers: admin and ACTIVE in the directory mirror (I2 questions).
SELECT * FROM directory_users WHERE admin AND status = 'ACTIVE' ORDER BY username, id;
