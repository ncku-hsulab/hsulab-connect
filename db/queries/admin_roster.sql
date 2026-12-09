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
