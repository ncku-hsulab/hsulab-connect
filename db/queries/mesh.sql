-- name: GetMeshHost :one
SELECT host_number FROM mesh_leases WHERE machine_id = @machine_id;

-- name: AllocateMeshHost :one
-- Caller holds LockMachine and has checked for an existing assignment in the same transaction.
-- No row means the candidate is taken, by a live or a retired lease.
INSERT INTO mesh_leases (host_number, machine_id)
SELECT @host_number, id FROM machines WHERE id = @machine_id AND disabled_at IS NULL
ON CONFLICT (host_number) DO NOTHING
RETURNING host_number;

-- name: GetMeshHead :one
SELECT version, head_hash, envelope FROM mesh_policies
WHERE machine_id = $1 ORDER BY version DESC LIMIT 1;

-- name: ListMeshHeadsForOwner :many
-- The newest connection rules of each personal machine of one owner.
SELECT m.id, m.name, p.envelope
FROM machines m
JOIN mesh_policies p ON p.machine_id = m.id AND p.version = (SELECT max(h.version) FROM mesh_policies h WHERE h.machine_id = m.id)
WHERE m.owner_user_id = @owner_user_id AND m.kind = 'PERSONAL' AND m.disabled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes x WHERE x.machine_id = m.id)
ORDER BY m.name, m.id;

-- name: InsertMeshPolicy :exec
INSERT INTO mesh_policies (machine_id, version, head_hash, envelope, uploaded_by_user_id)
VALUES ($1, $2, $3, $4, $5);

-- name: MeshOwnerView :many
SELECT m.id, m.owner_user_id, m.public_key, g.envelope AS genesis, p.envelope, p.version, m.kind, p.head_hash, l.host_number
FROM machines AS origin
JOIN machines AS m ON m.id = origin.id OR (
  origin.kind = 'PERSONAL' AND m.kind = 'PERSONAL' AND m.owner_user_id = origin.owner_user_id
)
JOIN machine_policy_versions AS g ON g.machine_id = m.id AND g.version = 1
JOIN mesh_policies AS p ON p.machine_id = m.id
JOIN mesh_leases AS l ON l.machine_id = m.id
WHERE origin.id = $1 AND origin.disabled_at IS NULL AND m.disabled_at IS NULL
AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes WHERE machine_id IN (origin.id,m.id))
AND EXISTS (SELECT 1 FROM mesh_policies AS own WHERE own.machine_id=origin.id)
ORDER BY m.id,p.version;

-- name: MeshScopeChanged :one
SELECT EXISTS(SELECT 1 FROM mesh_scope_changes WHERE machine_id=$1);

-- name: ProjectMeshGrant :execrows
-- Never re-use a retired ID or change the principal under an existing ID.
INSERT INTO mesh_grants(machine_id, version, grant_id, grantee_user_id, grantee_role_id)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (machine_id, grant_id) DO UPDATE SET version = EXCLUDED.version
WHERE mesh_grants.version = EXCLUDED.version - 1
  AND mesh_grants.grantee_user_id IS NOT DISTINCT FROM EXCLUDED.grantee_user_id
  AND mesh_grants.grantee_role_id IS NOT DISTINCT FROM EXCLUDED.grantee_role_id;

-- name: MeshNeighborEdges :many
-- Lookup starts at either the caller's grants or the caller's directory
-- principal. Never expand policies to search for a user or a role.
WITH candidates AS (
    SELECT s.id AS source_id, g.machine_id AS target_id, g.grant_id, g.version
    FROM mesh_grants g
    JOIN directory_users u ON u.id=g.grantee_user_id OR g.grantee_role_id=ANY(u.role_ids)
    JOIN machines s ON s.owner_user_id=u.id
    WHERE g.machine_id= @origin::uuid
    UNION ALL
    SELECT s.id AS source_id, g.machine_id AS target_id, g.grant_id, g.version
    FROM machines s
    JOIN directory_users u ON u.id=s.owner_user_id
    JOIN mesh_grants g ON g.grantee_user_id=u.id OR g.grantee_role_id=ANY(u.role_ids)
    WHERE s.id= @origin::uuid AND g.machine_id<>s.id
)
SELECT c.source_id, c.target_id, c.grant_id, c.version
FROM candidates c
JOIN machines s ON s.id=c.source_id
JOIN machines t ON t.id=c.target_id
WHERE s.kind='PERSONAL' AND (t.kind='LAB' OR (t.kind='PERSONAL' AND s.owner_user_id<>t.owner_user_id))
  AND s.disabled_at IS NULL AND t.disabled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes x WHERE x.machine_id IN (s.id,t.id))
  AND c.version = (SELECT max(p.version) FROM mesh_policies p WHERE p.machine_id=t.id)
  AND EXISTS (SELECT 1 FROM mesh_policies p WHERE p.machine_id=s.id)
  AND NOT EXISTS (SELECT 1 FROM machine_grants old WHERE old.machine_id=t.id AND old.id=c.grant_id
      AND (old.revoked_at IS NOT NULL OR old.expires_at<=now()))
ORDER BY c.target_id, c.source_id, c.grant_id;

-- name: MeshNeighborNodes :many
SELECT m.id,m.name,m.public_key,m.owner_user_id,m.kind,u.role_ids,l.host_number,p.version,p.head_hash,p.envelope
FROM machines m
LEFT JOIN directory_users u ON u.id=m.owner_user_id AND u.status='ACTIVE'
JOIN mesh_leases l ON l.machine_id=m.id
JOIN mesh_policies p ON p.machine_id=m.id AND p.version=(
    SELECT max(h.version) FROM mesh_policies h WHERE h.machine_id=m.id
)
WHERE m.id=ANY(@machine_ids::uuid[]) AND (m.kind='LAB' OR (m.kind='PERSONAL' AND u.id IS NOT NULL)) AND m.disabled_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes x WHERE x.machine_id=m.id)
ORDER BY m.id;

-- name: MeshNeighborKeys :many
-- Each owner's current chain, revoked keys included: a revoked root still names it (PROTOCOL.md 12.34). The links are
-- read only for a chain with a revoked key, whose proof needs all of them.
SELECT k.user_id,k.public_key,k.kind,k.chain_seq,(k.revoked_at IS NOT NULL)::bool AS revoked,
  (CASE WHEN bool_or(k.revoked_at IS NOT NULL) OVER (PARTITION BY k.user_id) THEN k.link_envelope END)::bytea AS link_envelope
FROM user_device_keys k
WHERE k.user_id=ANY(@user_ids::uuid[])
  AND k.chain_generation=(SELECT max(h.chain_generation) FROM user_device_keys h WHERE h.user_id=k.user_id)
ORDER BY k.user_id,k.chain_seq;

-- name: MeshGatewayRoutes :many
-- A route is an attachment only while its exact service is still published.
-- Match the head again when projecting the signed grant to avoid mixing versions.
SELECT r.machine_id, p.version, r.route_id, r.service, s.port
FROM directory_machine_routes r
JOIN machine_services s ON s.machine_id=r.machine_id AND s.name=r.service
JOIN mesh_policies p ON p.machine_id=r.machine_id AND p.version=(
    SELECT max(h.version) FROM mesh_policies h WHERE h.machine_id=r.machine_id
)
WHERE s.protocol='HTTP' AND s.public_route AND s.port<>22
  AND NOT EXISTS (
      SELECT 1 FROM access_changes c WHERE c.machine_id=r.machine_id AND c.cleared_at IS NULL
        AND c.kind IN ('remove_service','unpublish_route') AND c.target=r.service
  )
ORDER BY r.machine_id,r.route_id;

-- name: MeshTerminalHeads :many
-- Account authorization remains a separate requirement on every SSH stream.
SELECT p.machine_id, max(p.version)::bigint AS version
FROM mesh_policies p
WHERE NOT EXISTS (
    SELECT 1 FROM access_changes c WHERE c.machine_id=p.machine_id AND c.cleared_at IS NULL
      AND c.kind IN ('disable_ssh','disable_portal_cert')
)
GROUP BY p.machine_id
ORDER BY p.machine_id;
