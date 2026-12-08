-- name: InsertAuthorityChange :one
INSERT INTO machine_authority_changes (
    machine_id, proposer_user_id, target_kind, target_user_id, previous_owner, status,
    prev_version, prev_hash, offer, offer_hash, final_doc
) VALUES (
    @machine_id, @proposer_user_id, @target_kind, sqlc.narg('target_user_id'), @previous_owner, @status,
    @prev_version, @prev_hash, @offer, @offer_hash, sqlc.narg('final_doc')
)
RETURNING *;

-- name: GetAuthorityChange :one
SELECT * FROM machine_authority_changes WHERE id = @id;

-- name: GetOpenAuthorityChangeForMachine :one
SELECT * FROM machine_authority_changes
WHERE machine_id = @machine_id AND status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE');

-- name: ListAuthorityChangesForMachine :many
SELECT * FROM machine_authority_changes
WHERE machine_id = @machine_id
ORDER BY created_at DESC, id
LIMIT 50;

-- name: ListAuthorityOffersForUser :many
-- Handovers waiting for this user's acceptance.
SELECT * FROM machine_authority_changes
WHERE target_user_id = @user_id AND status = 'PENDING_ACCEPTANCE'
ORDER BY created_at DESC, id
LIMIT 100;

-- name: SetAuthorityChangeAccepted :execrows
UPDATE machine_authority_changes
SET status = 'PENDING_SIGNATURE', acceptance = @acceptance, final_doc = @final_doc, updated_at = now()
WHERE id = @id AND status = 'PENDING_ACCEPTANCE';

-- name: EndAuthorityChange :execrows
-- Moves an open change to a final state (DECLINED, CANCELED).
UPDATE machine_authority_changes
SET status = @status, decided_by_user_id = sqlc.narg('decided_by_user_id'), decided_at = now(), updated_at = now()
WHERE id = @id AND status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE');

-- name: EndOpenAuthorityChangesForMachine :execrows
-- Applies or retires the open change of a machine when a version with a change of authority is accepted.
UPDATE machine_authority_changes
SET status = @status, applied_version = sqlc.narg('applied_version'),
    decided_by_user_id = sqlc.narg('decided_by_user_id'), decided_at = now(), updated_at = now()
WHERE machine_id = @machine_id AND status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE');

-- name: ListDirectoryUsersByUsername :many
SELECT * FROM directory_users WHERE username = @username ORDER BY id;
