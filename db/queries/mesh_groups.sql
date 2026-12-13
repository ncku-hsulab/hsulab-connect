-- name: LockMeshGroup :exec
-- Serialize the first version too, when no row exists to lock.
SELECT pg_advisory_xact_lock(hashtextextended('mesh-group:' || (@group_id::uuid)::text, 0));

-- name: ListMeshGroups :many
SELECT DISTINCT ON (group_id) * FROM mesh_groups ORDER BY group_id, version DESC;

-- name: GetMeshGroup :one
SELECT * FROM mesh_groups WHERE group_id = $1 ORDER BY version DESC LIMIT 1;

-- name: InsertMeshGroup :exec
INSERT INTO mesh_groups (group_id, version, head_hash, document, uploaded_by_user_id)
VALUES ($1, $2, $3, $4, $5);

-- name: ClearMeshGroupMembers :exec
DELETE FROM mesh_group_members WHERE group_id = $1;

-- name: InsertMeshGroupMembers :execrows
INSERT INTO mesh_group_members (group_id, version, machine_id)
SELECT @group_id::uuid, @version::bigint, m.id FROM machines m
WHERE m.id = ANY(@machine_ids::uuid[]) AND m.disabled_at IS NULL
AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes x WHERE x.machine_id=m.id);

-- name: MeshGroupPeers :many
-- Fetch a private document once per group, not once per possible pair.
-- The API checks both machine grants before disclosing any pair proof.
WITH peers AS (
    SELECT a.group_id, a.version, array_agg(b.machine_id ORDER BY b.machine_id)::uuid[] AS peer_ids
    FROM mesh_group_members a
    JOIN mesh_group_members b ON b.group_id = a.group_id AND b.version = a.version AND b.machine_id <> a.machine_id
    JOIN machines origin ON origin.id = a.machine_id
    JOIN machines peer ON peer.id = b.machine_id
    WHERE a.machine_id = @machine_id AND origin.disabled_at IS NULL AND peer.disabled_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM mesh_scope_changes s WHERE s.machine_id IN (a.machine_id, b.machine_id))
    GROUP BY a.group_id, a.version
)
SELECT g.group_id, g.version, g.head_hash, g.document, p.peer_ids
FROM peers p
JOIN mesh_groups g ON g.group_id = p.group_id AND g.version = p.version
WHERE NOT EXISTS (SELECT 1 FROM mesh_groups newer WHERE newer.group_id = g.group_id AND newer.version > g.version)
ORDER BY g.group_id;
