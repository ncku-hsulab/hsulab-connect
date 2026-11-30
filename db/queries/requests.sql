-- name: InsertAccessRequest :one
INSERT INTO machine_access_requests (
    machine_id, requester_user_id, device_key_id, permissions, ssh_accounts,
    duration_sec, reason, expires_at
) VALUES (
    @machine_id, @requester_user_id, @device_key_id, @permissions, @ssh_accounts,
    @duration_sec, @reason, @expires_at
)
RETURNING *;

-- name: GetAccessRequest :one
SELECT * FROM machine_access_requests WHERE id = @id;

-- name: CountPendingAccessRequestsForRequester :one
SELECT count(*) FROM machine_access_requests
WHERE requester_user_id = @requester_user_id AND status = 'PENDING';

-- name: ListOutgoingAccessRequests :many
SELECT * FROM machine_access_requests
WHERE requester_user_id = @requester_user_id
ORDER BY created_at DESC
LIMIT @max_rows;

-- name: ListIncomingAccessRequests :many
-- Requests for machines the user owns, and for lab machines when the user is an administrator.
SELECT r.* FROM machine_access_requests r
JOIN machines m ON m.id = r.machine_id
WHERE m.owner_user_id = @user_id OR (@is_admin::boolean AND m.kind = 'LAB')
ORDER BY r.created_at DESC
LIMIT @max_rows;

-- name: DecideAccessRequest :one
-- Only a PENDING request can be decided. Zero rows means it already moved on.
UPDATE machine_access_requests
SET status = @status,
    decided_by_id = @decided_by_id,
    decided_at = now(),
    grant_id = @grant_id
WHERE id = @id AND status = 'PENDING'
RETURNING *;

-- name: ExpirePendingAccessRequests :execrows
UPDATE machine_access_requests
SET status = 'EXPIRED', decided_at = now()
WHERE status = 'PENDING' AND expires_at <= now();

-- name: DeleteFinishedAccessRequestsBefore :execrows
DELETE FROM machine_access_requests
WHERE status <> 'PENDING' AND decided_at < @cutoff;

-- name: ExpirePendingAccessRequestsReturning :many
-- Expiry job: moves overdue requests to EXPIRED and returns them so the requester can be notified.
UPDATE machine_access_requests
SET status = 'EXPIRED', decided_at = now()
WHERE status = 'PENDING' AND expires_at <= now()
RETURNING id, machine_id, requester_user_id;

-- name: SetDenyUndoWindow :one
-- Called in the deny transaction, right after DecideAccessRequest. Records the window and the state an undo
-- restores: PENDING with the same expires_at.
UPDATE machine_access_requests
SET undo_until = @undo_until,
    undo_previous_status = 'PENDING',
    undo_previous_expires_at = @previous_expires_at
WHERE id = @id AND status = 'DENIED'
RETURNING *;

-- name: RestoreDeniedAccessRequest :one
-- Undo: only inside the window, only for a denial that is not final and not undone yet.
UPDATE machine_access_requests
SET status = 'PENDING', decided_by_id = NULL, decided_at = NULL,
    undone_at = now(), undone_by_id = @undone_by_id
WHERE id = @id AND status = 'DENIED' AND undone_at IS NULL AND decision_final_at IS NULL
  AND undo_until > now() AND expires_at > now()
RETURNING *;

-- name: FinalizeDeniedRequests :many
-- Final decision: denials whose window has ended without an undo. Returns them for the audit trail.
UPDATE machine_access_requests
SET decision_final_at = now()
WHERE status = 'DENIED' AND decision_final_at IS NULL AND undone_at IS NULL AND undo_until <= now()
RETURNING id, machine_id, decided_by_id;
