-- name: InsertDeviceLinkRequest :one
INSERT INTO device_link_requests (code, user_id, public_key, noise_key, label, expires_at, kind, credential_id)
VALUES (@code, @user_id, @public_key, @noise_key, @label, @expires_at, @kind, @credential_id)
RETURNING *;

-- name: GetDeviceLinkRequest :one
SELECT * FROM device_link_requests WHERE code = @code;

-- name: ListPendingDeviceLinkRequests :many
-- The caller's open requests, newest first (the dashboard continues a CLI sign-in with the one for its key).
SELECT * FROM device_link_requests
WHERE user_id = @user_id AND linked_at IS NULL AND expires_at > now()
ORDER BY created_at DESC
LIMIT 20;

-- name: MarkDeviceLinkRequestLinked :execrows
-- Single use: only a pending, unexpired request can be linked, and only once.
UPDATE device_link_requests
SET linked_at = now(), linked_key_id = @linked_key_id
WHERE code = @code AND linked_at IS NULL AND expires_at > now();
