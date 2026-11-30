-- name: InsertDeviceLinkRequest :one
INSERT INTO device_link_requests (code, user_id, public_key, noise_key, label, expires_at)
VALUES (@code, @user_id, @public_key, @noise_key, @label, @expires_at)
RETURNING *;

-- name: GetDeviceLinkRequest :one
SELECT * FROM device_link_requests WHERE code = @code;

-- name: MarkDeviceLinkRequestLinked :execrows
-- Single use: only a pending, unexpired request can be linked, and only once.
UPDATE device_link_requests
SET linked_at = now(), linked_key_id = @linked_key_id
WHERE code = @code AND linked_at IS NULL AND expires_at > now();
