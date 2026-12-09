-- name: GetLiveSessionKeyByKeyID :one
-- The caller's live (not revoked) session key with this key ID, expired or not.
SELECT * FROM session_keys WHERE user_id = @user_id AND key_id = @key_id AND revoked_at IS NULL;

-- name: SessionKeyWasRevoked :one
SELECT EXISTS (
    SELECT 1 FROM session_keys WHERE user_id = @user_id AND key_id = @key_id AND revoked_at IS NOT NULL
);

-- name: InsertSessionKey :one
INSERT INTO session_keys (user_id, key_id, public_key, label, sid, passkey_key_id, delegation, issued_at, expires_at)
VALUES (@user_id, @key_id, @public_key, @label, @sid, @passkey_key_id, @delegation, @issued_at, @expires_at)
RETURNING *;

-- name: RebindSessionKey :one
-- A re-bind replaces the delegation of a live key (PROTOCOL.md 12.3.2).
UPDATE session_keys
SET label = @label, sid = @sid, passkey_key_id = @passkey_key_id, delegation = @delegation,
    issued_at = @issued_at, expires_at = @expires_at
WHERE id = @id AND revoked_at IS NULL
RETURNING *;

-- name: GetSessionKey :one
SELECT * FROM session_keys WHERE id = @id;

-- name: ListSessionKeysForUser :many
-- The caller's live, unexpired session keys, newest first.
SELECT * FROM session_keys
WHERE user_id = @user_id AND revoked_at IS NULL AND expires_at > @now
ORDER BY issued_at DESC;

-- name: ListRevokedSessionKeysForUser :many
SELECT * FROM session_keys WHERE user_id = @user_id AND revoked_at IS NOT NULL;

-- name: GetLiveSessionKeyForSID :one
-- The newest live session key a sign-in registered (its label names the requesting device).
SELECT * FROM session_keys
WHERE user_id = @user_id AND sid = @sid AND revoked_at IS NULL AND expires_at > @now
ORDER BY issued_at DESC
LIMIT 1;

-- name: RevokeSessionKey :one
UPDATE session_keys SET revoked_at = now(), revoke_reason = @reason
WHERE id = @id AND revoked_at IS NULL
RETURNING *;

-- name: RevokeSessionKeysByPasskey :many
-- A Passkey left the chain: every live key it delegated stops signing.
UPDATE session_keys SET revoked_at = now(), revoke_reason = 'passkey_removed'
WHERE user_id = @user_id AND passkey_key_id = @passkey_key_id AND revoked_at IS NULL
RETURNING *;

-- name: RevokeSessionKeysOfRevokedSessions :many
-- Sign-out, 登出全部 and administrator revocations reach Connect as directory_revoked_sessions.
UPDATE session_keys SET revoked_at = now(), revoke_reason = 'signed_out'
WHERE revoked_at IS NULL AND sid IN (SELECT r.sid FROM directory_revoked_sessions r)
RETURNING *;

-- name: TouchSessionKey :exec
UPDATE session_keys SET last_used_at = @used_at WHERE id = @id;

-- name: DeleteSessionKeysExpiredBefore :execrows
DELETE FROM session_keys WHERE expires_at < @cutoff;
