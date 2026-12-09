-- Pending decisions (PROTOCOL.md 12.16): one table and one state machine for access requests, signing requests,
-- device-link requests and account confirmations. internal/pending is the only writer.

-- name: InsertPendingDecision :one
INSERT INTO pending_decisions (id, kind, user_id, machine_id, code, body, created_at, expires_at)
VALUES (@id, @kind, @user_id, @machine_id, @code, @body, @created_at, @expires_at)
RETURNING *;

-- name: GetPendingDecision :one
SELECT * FROM pending_decisions WHERE kind = @kind AND id = @id;

-- name: GetPendingDecisionByCode :one
SELECT * FROM pending_decisions WHERE kind = @kind AND code = @code;

-- name: DecidePendingDecision :one
-- The one decision of a pending row: only a PENDING row before its expiry moves, and only once. Zero rows means it
-- already moved on or expired.
UPDATE pending_decisions
SET status = @status, decided_by_id = @decided_by_id, decided_at = @now, outcome = @outcome
WHERE kind = @kind AND id = @id AND status = 'PENDING' AND expires_at > @now
RETURNING *;

-- name: SettlePendingDecision :one
-- The outcome of an approved decision that is carried out later (an account confirmation's daemon result). Only an
-- approved row without an outcome takes one.
UPDATE pending_decisions
SET outcome = @outcome
WHERE kind = @kind AND id = @id AND status = 'APPROVED' AND outcome IS NULL
RETURNING *;

-- name: ExpirePendingDecisions :many
-- The expiry job: every pending row past its time becomes EXPIRED, and is returned so its requester can be told.
UPDATE pending_decisions
SET status = 'EXPIRED', decided_at = @now
WHERE status = 'PENDING' AND expires_at <= @now
RETURNING *;

-- name: OpenUndoWindow :one
-- A denial its decider may take back until @undo_until. Set in the transaction of the denial.
UPDATE pending_decisions SET undo_until = @undo_until
WHERE kind = @kind AND id = @id AND status = 'DENIED'
RETURNING *;

-- name: UndoDenial :one
-- Undo: only inside the window, only for a denial that is not final and not undone yet, and only before the request
-- itself expires. The row is PENDING again with its own expires_at.
UPDATE pending_decisions
SET status = 'PENDING', decided_by_id = NULL, decided_at = NULL, outcome = NULL, undone_at = @now, undone_by_id = @undone_by_id
WHERE kind = @kind AND id = @id AND status = 'DENIED' AND undone_at IS NULL AND final_at IS NULL
  AND undo_until > @now AND expires_at > @now
RETURNING *;

-- name: FinalizeDenials :many
-- Denials whose undo window ended without an undo become final. Returned for the audit trail.
UPDATE pending_decisions
SET final_at = @now
WHERE status = 'DENIED' AND final_at IS NULL AND undone_at IS NULL AND undo_until <= @now
RETURNING *;

-- name: LockPendingDecisionsOf :exec
-- Serializes the open-row count of one person and kind.
SELECT pg_advisory_xact_lock(hashtextextended('pending:' || @kind::text || ':' || @user_id::text, 0));

-- name: CountOpenPendingDecisions :one
SELECT count(*)::integer FROM pending_decisions
WHERE kind = @kind AND user_id = @user_id AND status = 'PENDING' AND expires_at > @now;

-- name: ListOpenPendingDecisions :many
-- One person's open rows of a kind, newest first.
SELECT * FROM pending_decisions
WHERE kind = @kind AND user_id = @user_id AND status = 'PENDING' AND expires_at > @now
ORDER BY created_at DESC
LIMIT @max_rows;

-- name: ListPendingDecisionsOf :many
-- One person's rows of a kind in any state, newest first.
SELECT * FROM pending_decisions
WHERE kind = @kind AND user_id = @user_id
ORDER BY created_at DESC
LIMIT @max_rows;

-- name: ListIncomingAccessRequests :many
-- Access requests for machines the user owns, and for lab machines when the user is an administrator.
SELECT d.* FROM pending_decisions d
JOIN machines m ON m.id = d.machine_id
WHERE d.kind = 'access_request' AND (m.owner_user_id = @user_id OR (@is_admin::boolean AND m.kind = 'LAB'))
ORDER BY d.created_at DESC
LIMIT @max_rows;

-- name: CountOpenAccessRequestsForMachine :one
SELECT count(*) FROM pending_decisions
WHERE kind = 'access_request' AND machine_id = @machine_id AND status = 'PENDING' AND expires_at > @now;

-- name: FindSignedRequestForPayload :one
-- An approval on another device: the requesting session uploads a signature another session of the same person made.
SELECT * FROM pending_decisions
WHERE kind = 'signing_request' AND user_id = @user_id AND status = 'APPROVED'
  AND body->>'requesterSid' = @requester_sid::text AND body->>'payload' = @payload::text
  AND outcome->'signature'->>'keyId' = @key_id::text AND outcome->'signature'->>'signature' = @signature_value::text
ORDER BY decided_at DESC
LIMIT 1;

-- name: DeleteFinishedPendingDecisionsBefore :execrows
-- A decided row is history for 30 days.
DELETE FROM pending_decisions WHERE status <> 'PENDING' AND decided_at < @cutoff;
