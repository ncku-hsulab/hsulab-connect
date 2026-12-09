-- name: ListAdminUsers :many
-- Trusted administrator candidates: ACTIVE, admin in Portal's directory, and not an automation account (internal/adminset).
SELECT * FROM directory_users WHERE admin AND status = 'ACTIVE' AND NOT automation ORDER BY id;
