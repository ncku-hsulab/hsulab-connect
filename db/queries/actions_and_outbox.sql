-- name: InsertActionToken :exec
INSERT INTO action_tokens (jti, request_id, recipient_user_id, action, expires_at)
VALUES (@jti, @request_id, @recipient_user_id, @action, @expires_at);

-- name: ConsumeActionToken :execrows
-- Single use: the token must match its request and recipient, be unused and unexpired.
UPDATE action_tokens
SET consumed_at = now()
WHERE jti = @jti AND request_id = @request_id AND recipient_user_id = @recipient_user_id
  AND action = @action AND consumed_at IS NULL AND expires_at > now();

-- name: InsertBridgeOutbox :exec
INSERT INTO bridge_outbox (id, channel, machine_id, payload)
VALUES (@id, @channel, @machine_id, @payload)
ON CONFLICT (id) DO NOTHING;

-- name: ListDueBridgeOutbox :many
SELECT * FROM bridge_outbox
WHERE channel = @channel AND done_at IS NULL AND next_attempt_at <= now()
ORDER BY created_at
LIMIT @max_rows;

-- name: MarkBridgeOutboxDone :execrows
UPDATE bridge_outbox SET done_at = now(), last_error = NULL WHERE id = @id;

-- name: MarkBridgeOutboxRetry :execrows
UPDATE bridge_outbox
SET attempts = attempts + 1, next_attempt_at = @next_attempt_at, last_error = @last_error
WHERE id = @id;

-- name: SupersedePendingMachineEvents :execrows
-- Coalescing: a newer event of the same type replaces pending ones for that machine.
DELETE FROM bridge_outbox
WHERE channel = 'machine_event' AND done_at IS NULL
  AND machine_id = CAST(@machine_id AS uuid)
  AND payload->>'type' = CAST(@event_type AS text);

-- name: DeleteBridgeOutboxDoneBefore :execrows
DELETE FROM bridge_outbox WHERE done_at IS NOT NULL AND done_at < @cutoff;

-- name: DeleteActionTokensExpiredBefore :execrows
DELETE FROM action_tokens WHERE expires_at < @cutoff;
