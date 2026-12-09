-- name: ListAdminRosterVersions :many
SELECT * FROM admin_roster_versions ORDER BY version;

-- name: GetLatestAdminRosterVersion :one
SELECT * FROM admin_roster_versions ORDER BY version DESC LIMIT 1;

-- name: InsertAdminRosterVersion :one
-- Returns no row when the version (or its hash) is already stored: a concurrent submit of the same version loses.
INSERT INTO admin_roster_versions (version, hash, envelope, issued_at, signer_user_id)
VALUES (@version, @hash, @envelope, @issued_at, @signer_user_id)
ON CONFLICT DO NOTHING
RETURNING version;

-- name: ListRosterAdminUsers :many
-- Administrators who may be named by a roster: ACTIVE, admin in Portal's directory, and not an automation account.
SELECT * FROM directory_users WHERE admin AND status = 'ACTIVE' AND NOT automation ORDER BY id;

-- name: GetAdminRosterPending :one
SELECT * FROM admin_roster_pending WHERE id = 1;

-- name: UpsertAdminRosterPending :exec
INSERT INTO admin_roster_pending (id, version, envelope, created_by, created_at, expires_at)
VALUES (1, @version, @envelope, @created_by, now(), @expires_at)
ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, envelope = EXCLUDED.envelope,
    created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at;

-- name: UpdateAdminRosterPendingEnvelope :exec
UPDATE admin_roster_pending SET envelope = @envelope WHERE id = 1;

-- name: DeleteAdminRosterPending :exec
DELETE FROM admin_roster_pending WHERE id = 1;
