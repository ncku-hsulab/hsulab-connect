-- name: InsertGrant :one
INSERT INTO machine_grants (
    id, machine_id, grantee_user_id, grantee_role_id, permissions, ssh_accounts,
    device_key_id, expires_at, policy_version, request_id
) VALUES (
    @id, @machine_id, @grantee_user_id, @grantee_role_id, @permissions, @ssh_accounts,
    @device_key_id, @expires_at, @policy_version, @request_id
)
RETURNING *;

-- name: UpsertPolicyGrant :exec
-- Mirrors a grant of an accepted signed policy. A revoked grant is never re-activated.
INSERT INTO machine_grants (
    id, machine_id, grantee_user_id, grantee_role_id, permissions, ssh_accounts,
    device_key_id, expires_at, policy_version, request_id
) VALUES (
    @id, @machine_id, @grantee_user_id, @grantee_role_id, @permissions, @ssh_accounts,
    @device_key_id, @expires_at, @policy_version, @request_id
)
ON CONFLICT (id) DO UPDATE SET
    permissions = EXCLUDED.permissions,
    ssh_accounts = EXCLUDED.ssh_accounts,
    device_key_id = EXCLUDED.device_key_id,
    expires_at = EXCLUDED.expires_at,
    policy_version = EXCLUDED.policy_version
WHERE machine_grants.revoked_at IS NULL AND machine_grants.machine_id = EXCLUDED.machine_id;

-- name: GetGrant :one
SELECT * FROM machine_grants WHERE id = @id;

-- name: ListGrantsForMachine :many
SELECT * FROM machine_grants WHERE machine_id = @machine_id ORDER BY created_at;

-- name: ListActiveGrantsForMachine :many
SELECT * FROM machine_grants
WHERE machine_id = @machine_id
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY created_at;

-- name: ListActiveGrantsForGrantee :many
-- Active grants a user holds directly (used when the user is disabled or deleted).
SELECT * FROM machine_grants
WHERE grantee_user_id = @user_id AND revoked_at IS NULL;

-- name: RevokeGrant :one
-- Reduce-access action: no signature needed. Zero rows means already revoked or not on this machine.
UPDATE machine_grants
SET revoked_at = now(), revoked_by_id = @revoked_by_id
WHERE id = @id AND machine_id = @machine_id AND revoked_at IS NULL
RETURNING *;

-- name: RevokeGrantsByDeviceKey :many
UPDATE machine_grants
SET revoked_at = now(), revoked_by_id = @revoked_by_id
WHERE device_key_id = @device_key_id AND revoked_at IS NULL
RETURNING *;

-- name: DeleteFinishedGrantsBefore :execrows
-- Expired or revoked grants older than the retention window.
DELETE FROM machine_grants
WHERE (revoked_at IS NOT NULL AND revoked_at < @cutoff)
   OR (revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at < @cutoff);

-- name: ListGrantsNeedingExpiryNotice :many
-- Active user grants that end within the next hour (access_expiring). Idempotent on the caller side.
SELECT * FROM machine_grants
WHERE revoked_at IS NULL
  AND grantee_user_id IS NOT NULL
  AND expires_at > now()
  AND expires_at <= now() + interval '1 hour'
ORDER BY expires_at, id;

-- name: ListGrantsEndedForNotice :many
-- User grants that expired or were revoked after @since (grant_ended). Idempotent on the caller side.
SELECT * FROM machine_grants
WHERE grantee_user_id IS NOT NULL
  AND (
    (revoked_at IS NOT NULL AND revoked_at > @since)
    OR (revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= now() AND expires_at > @since)
  )
ORDER BY id;

-- name: SetGrantIntroducedBy :exec
UPDATE machine_grants SET introduced_by_key_id = @introduced_by_key_id
WHERE id = @id AND introduced_by_key_id IS NULL;

-- name: ListActiveGrantsIntroducedBy :many
-- Still-valid grants that a policy signer introduced (for the revocation preview).
SELECT * FROM machine_grants
WHERE introduced_by_key_id = @introduced_by_key_id
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY machine_id, id;

-- name: ListActiveGrantsForRoles :many
-- Active role grants for any of the given directory role IDs (membership from the directory mirror).
SELECT * FROM machine_grants
WHERE grantee_role_id = ANY (@role_ids::uuid[])
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
ORDER BY machine_id, created_at;

-- name: ListGrantsForMachines :many
-- The grants of every listed machine in one read (GET /machines).
SELECT * FROM machine_grants WHERE machine_id = ANY (@machine_ids::uuid[]) ORDER BY machine_id, created_at;
