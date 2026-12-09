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
