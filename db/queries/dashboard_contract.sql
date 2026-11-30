-- name: InsertMachineTombstone :exec
INSERT INTO machine_tombstones (machine_id, owner_user_id, public_key, noise_key, removal_id, expires_at)
VALUES (@machine_id, @owner_user_id, @public_key, @noise_key, @removal_id, @expires_at);

-- name: ListActiveTombstones :many
-- Snapshot: a tombstone keeps its daemon admitted only while its removal is still queued and inside its window.
SELECT t.* FROM machine_tombstones t
JOIN machine_account_removals r ON r.removal_id = t.removal_id
WHERE r.status = 'queued' AND r.expires_at > now() AND t.expires_at > now()
ORDER BY t.machine_id;

-- name: DeleteSettledTombstones :execrows
-- Expiry job: drops tombstones whose removal reported a result, expired, or whose window ended.
DELETE FROM machine_tombstones t
USING machine_account_removals r
WHERE r.removal_id = t.removal_id
  AND (r.status <> 'queued' OR r.expires_at <= now() OR t.expires_at <= now());

-- name: CountPendingAccessRequestsForMachine :one
SELECT count(*) FROM machine_access_requests
WHERE machine_id = @machine_id AND status = 'PENDING' AND expires_at > now();

-- name: GetPortalKeyPin :one
SELECT * FROM machine_portal_key_pins WHERE machine_id = @machine_id;

-- name: SetMachineDirectoryStatus :execrows
UPDATE machines SET directory_trusted = @trusted, directory_kid = @kid WHERE id = @machine_id;
