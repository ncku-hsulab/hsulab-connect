-- name: InsertTerminalKey :one
INSERT INTO terminal_keys (user_id, machine_id, key_id, public_key, noise_key, label, sid, signer_key_id, document, issued_at, open_until, expires_at)
VALUES (@user_id, @machine_id, @key_id, @public_key, @noise_key, @label, @sid, @signer_key_id, @document, @issued_at, @open_until, @expires_at)
RETURNING *;

-- name: CountTerminalKeysSince :one
SELECT count(*) FROM terminal_keys WHERE user_id = @user_id AND created_at > @since;

-- name: GetTerminalKeyByKeyID :one
SELECT * FROM terminal_keys WHERE key_id = @key_id;

-- name: RevokeTerminalKey :one
-- The person's own tab closed (DELETE /terminal-keys/{keyId}).
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = @reason
WHERE user_id = @user_id AND key_id = @key_id AND revoked_at IS NULL
RETURNING *;

-- name: RevokeTerminalKeysOfRevokedSessions :many
-- Sign-out, 登出全部 and administrator revocations end the terminals of that sign-in.
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = 'signed_out'
WHERE revoked_at IS NULL AND expires_at > now() AND sid IN (SELECT r.sid FROM directory_revoked_sessions r)
RETURNING *;

-- name: RevokeTerminalKeysBySigner :many
-- The Passkey or session key that signed them was revoked.
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = 'signer_revoked'
WHERE user_id = @user_id AND signer_key_id = ANY(@signer_key_ids::text[]) AND revoked_at IS NULL AND expires_at > now()
RETURNING *;

-- name: RevokeTerminalKeysOfUser :many
-- The account was disabled or removed.
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = 'user_disabled'
WHERE user_id = @user_id AND revoked_at IS NULL AND expires_at > now()
RETURNING *;

-- name: ListLiveTerminalKeys :many
-- Unrevoked, unexpired terminal keys, for the relay snapshot.
SELECT * FROM terminal_keys WHERE revoked_at IS NULL AND expires_at > @now ORDER BY created_at;

-- name: DeleteTerminalKeysExpiredBefore :execrows
DELETE FROM terminal_keys WHERE expires_at < @cutoff;

-- name: GetTerminalKey :one
SELECT * FROM terminal_keys WHERE id = @id;

-- name: RevokeTerminalKeysOfUserRights :many
-- The person lost administrator rights or an SSH grant: every live terminal key of the person ends.
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = 'rights_reduced'
WHERE user_id = @user_id AND revoked_at IS NULL AND expires_at > now()
RETURNING *;

-- name: RevokeTerminalKeysOfMachineRights :many
-- The person lost SSH on one machine (a revoked SSH grant): that machine's live terminal keys end.
UPDATE terminal_keys SET revoked_at = now(), revoke_reason = 'rights_reduced'
WHERE user_id = @user_id AND machine_id = @machine_id AND revoked_at IS NULL AND expires_at > now()
RETURNING *;
