-- Access changes (PROTOCOL.md 12.15): one row per reduction of access, written by internal/accesschange together with its
-- feed item. Rows are never edited except to set cleared_at.

-- name: InsertAccessChange :one
INSERT INTO access_changes (
    id, feed_seq, kind, machine_id, user_id, grant_id, key_id, target, reason,
    chain_seq, head_hash, envelope, actor_user_id, server_time
) VALUES (
    @id, @feed_seq, @kind, @machine_id, @user_id, @grant_id, @key_id, @target, @reason,
    @chain_seq, @head_hash, @envelope, @actor_user_id, @server_time
)
RETURNING *;

-- name: ListActiveAccessChanges :many
-- Snapshot: every change still in force, at the feed seq it was announced at. A removed machine is state of its
-- machine_key item (a tombstone or a disabled row), so its change is not replayed.
SELECT * FROM access_changes
WHERE cleared_at IS NULL AND kind <> 'machine_removed'
ORDER BY feed_seq;

-- name: ListActiveReductionsForMachine :many
-- The policy reductions of a machine still in force, in the order they were made.
SELECT * FROM access_changes
WHERE machine_id = CAST(@machine_id AS uuid) AND cleared_at IS NULL
  AND kind IN ('disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')
ORDER BY server_time, id;

-- name: ListActiveReductionsForMachines :many
-- ListActiveReductionsForMachine for every listed machine in one read (GET /machines, GET /mesh-network).
SELECT * FROM access_changes
WHERE machine_id = ANY (@machine_ids::uuid[]) AND cleared_at IS NULL
  AND kind IN ('disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')
ORDER BY server_time, id;

-- name: ClearReductionsAcceptedBefore :many
-- A policy version clears every policy reduction of its machine that Connect accepted before it: the reductions whose
-- feed item comes before the version's (PROTOCOL.md 12.1a, 12.20). The signer-chosen issuedAt plays no part.
UPDATE access_changes SET cleared_at = now()
WHERE machine_id = CAST(@machine_id AS uuid) AND cleared_at IS NULL AND feed_seq < @policy_seq
  AND kind IN ('disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')
RETURNING *;

-- name: ClearUserDisabledChanges :many
-- A user who is ACTIVE again is no longer disabled (the grants they lost stay revoked).
UPDATE access_changes SET cleared_at = now()
WHERE kind = 'user_disabled' AND user_id = @user_id AND cleared_at IS NULL
RETURNING *;

-- name: ClearChange :many
-- An event change (admin_removed) is cleared in the transaction that records it: the live feed item reaches the relay,
-- and the snapshot does not replay it.
UPDATE access_changes SET cleared_at = server_time
WHERE id = @id AND cleared_at IS NULL
RETURNING *;

-- name: ListGrantsExpiredUnrecorded :many
-- Grants whose time has passed and that no grant_expired change records yet. Revoked grants are recorded as revoked.
SELECT * FROM machine_grants g
WHERE g.revoked_at IS NULL AND g.expires_at IS NOT NULL AND g.expires_at <= @now
  AND NOT EXISTS (SELECT 1 FROM access_changes c WHERE c.kind = 'grant_expired' AND c.grant_id = g.id)
ORDER BY g.expires_at, g.id
LIMIT @max_rows;

-- name: ListEndedGrantIDs :many
-- Every grant ID that ever ended on a machine. Grant changes are never cleared or deleted, so an ended ID is known here
-- even after retention dropped its machine_grants row.
SELECT DISTINCT grant_id::uuid AS grant_id FROM access_changes
WHERE machine_id = CAST(@machine_id AS uuid) AND kind IN ('grant_revoked', 'grant_expired') AND cleared_at IS NULL;

-- name: DeleteClearedAccessChangesBefore :execrows
-- A cleared change is history: it is kept 30 days after it was cleared. A change in force is state and is kept, except a
-- session key's: a session key lives at most 30 days (policy.MaxSessionKeyLifetime), so 30 days after its revocation the key
-- has expired everywhere and the change says nothing more.
DELETE FROM access_changes
WHERE (cleared_at IS NOT NULL AND cleared_at < @cutoff)
   OR (kind = 'session_key' AND server_time < @cutoff);
