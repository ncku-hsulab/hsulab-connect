-- name: GetDirectoryUser :one
SELECT * FROM directory_users WHERE id = @id;

-- name: UpsertDirectoryUser :exec
INSERT INTO directory_users (id, username, email, name, picture, status, role_ids, admin, has_passkey, passkey_key_ids, automation, updated_at)
VALUES (@id, @username, @email, @name, @picture, @status, @role_ids, @admin, @has_passkey, COALESCE(@passkey_key_ids::text[], '{}'), @automation, now())
ON CONFLICT (id) DO UPDATE SET
    username = EXCLUDED.username,
    email = EXCLUDED.email,
    name = EXCLUDED.name,
    picture = EXCLUDED.picture,
    status = EXCLUDED.status,
    role_ids = EXCLUDED.role_ids,
    admin = EXCLUDED.admin,
    has_passkey = EXCLUDED.has_passkey,
    passkey_key_ids = EXCLUDED.passkey_key_ids,
    automation = EXCLUDED.automation,
    updated_at = now();

-- name: DeleteDirectoryUser :execrows
DELETE FROM directory_users WHERE id = @id;

-- name: DeleteAllDirectoryUsers :exec
DELETE FROM directory_users;

-- name: UpsertDirectoryRole :exec
INSERT INTO directory_roles (id, name) VALUES (@id, @name)
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name;

-- name: DeleteDirectoryRole :execrows
DELETE FROM directory_roles WHERE id = @id;

-- name: DeleteAllDirectoryRoles :exec
DELETE FROM directory_roles;

-- name: UpsertRevokedSession :exec
INSERT INTO directory_revoked_sessions (sid, expires_at) VALUES (@sid, @expires_at)
ON CONFLICT (sid) DO UPDATE SET expires_at = EXCLUDED.expires_at;

-- name: DeleteAllRevokedSessions :exec
DELETE FROM directory_revoked_sessions;

-- name: IsSessionRevoked :one
SELECT EXISTS (
    SELECT 1 FROM directory_revoked_sessions WHERE sid = @sid AND expires_at > now()
) AS revoked;

-- name: DeleteRevokedSessionsExpiredBefore :execrows
DELETE FROM directory_revoked_sessions WHERE expires_at < @cutoff;

-- name: GetDirectoryState :one
SELECT * FROM directory_state WHERE id = 1;

-- name: UpsertDirectoryState :exec
INSERT INTO directory_state (id, generation, digest, applied_at) VALUES (1, @generation, @digest, now())
ON CONFLICT (id) DO UPDATE SET generation = EXCLUDED.generation, digest = EXCLUDED.digest, applied_at = now();

-- name: UpsertMachineRoute :exec
INSERT INTO directory_machine_routes (route_id, machine_id, host, service, mode, lease, revision)
VALUES (@route_id, @machine_id, @host, @service, @mode, @lease, @revision)
ON CONFLICT (route_id) DO UPDATE SET
    machine_id = EXCLUDED.machine_id,
    host = EXCLUDED.host,
    service = EXCLUDED.service,
    mode = EXCLUDED.mode,
    lease = EXCLUDED.lease,
    revision = EXCLUDED.revision
WHERE directory_machine_routes.revision <= EXCLUDED.revision;

-- name: DeleteMachineRoute :execrows
DELETE FROM directory_machine_routes WHERE route_id = @route_id;

-- name: DeleteAllMachineRoutes :exec
DELETE FROM directory_machine_routes;

-- name: ListMachineRoutes :many
SELECT * FROM directory_machine_routes WHERE machine_id = @machine_id ORDER BY host;

-- name: ListLeasedRouteIDs :many
-- TEMPORARY routes only: persistent machine routes are never renewed.
SELECT route_id FROM directory_machine_routes WHERE lease = 'TEMPORARY' ORDER BY route_id LIMIT @max_rows;

-- name: GetActiveSSHCA :one
SELECT * FROM ssh_ca_keys WHERE active;

-- name: InsertSSHCAKey :one
INSERT INTO ssh_ca_keys (public_key, sealed_private_key, active)
VALUES (@public_key, @sealed_private_key, @active)
RETURNING *;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (actor_user_id, machine_id, action, subject, detail)
VALUES (@actor_user_id, @machine_id, @action, @subject, @detail);

-- name: ListAuditEventsForMachine :many
SELECT * FROM audit_events
WHERE machine_id = @machine_id AND occurred_at > @since
ORDER BY occurred_at DESC
LIMIT @max_rows;

-- name: DeleteAuditEventsBefore :execrows
DELETE FROM audit_events WHERE occurred_at < @cutoff;

-- name: ListDirectoryUsers :many
SELECT * FROM directory_users ORDER BY id;

-- name: GetDirectoryRole :one
SELECT * FROM directory_roles WHERE id = @id;

-- name: ListDirectoryRoles :many
SELECT * FROM directory_roles ORDER BY id;

-- name: ListRevokedSessions :many
SELECT * FROM directory_revoked_sessions ORDER BY sid;

-- name: ListAllMachineRoutes :many
SELECT * FROM directory_machine_routes ORDER BY route_id;

-- name: NextAccessViewVersion :one
SELECT nextval('access_view_version')::bigint AS version;

-- name: GetAccessViewState :one
SELECT * FROM access_view_state WHERE owner_user_id = @owner_user_id;

-- name: UpsertAccessViewState :exec
INSERT INTO access_view_state (owner_user_id, version, digest, entries, updated_at)
VALUES (@owner_user_id, @version, @digest, @entries, now())
ON CONFLICT (owner_user_id) DO UPDATE SET version = EXCLUDED.version, digest = EXCLUDED.digest,
    entries = EXCLUDED.entries, updated_at = now();

-- name: ListAccessViewStates :many
SELECT * FROM access_view_state ORDER BY owner_user_id;

-- name: ListAllRouteAttachments :many
SELECT r.route_id, r.machine_id, r.service, r.host, r.revision, s.port
FROM directory_machine_routes r
JOIN machine_services s ON s.machine_id = r.machine_id AND s.name = r.service
ORDER BY r.route_id;

-- name: ListFeedRevocations :many
SELECT * FROM feed_items WHERE kind = 'revocation' ORDER BY seq;

-- name: MaxFeedSeq :one
SELECT COALESCE(MAX(seq), 0)::bigint AS seq FROM feed_items;

-- name: ListRoutesForService :many
-- Routes that target one service of a machine. A policy that changes the service port re-announces them (PROTOCOL.md 8.5, D).
SELECT route_id, machine_id, service, host FROM directory_machine_routes WHERE machine_id = @machine_id AND service = @service ORDER BY route_id;
