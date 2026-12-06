-- name: ListMachineChanges :many
-- The pending machine changes (P8), oldest first. Each row is one machine with its merged kinds.
SELECT * FROM machine_changes ORDER BY changed_at, machine_id LIMIT @max_rows;

-- name: DeleteSentMachineChange :execrows
-- Removes a change once Portal took it, unless it merged a newer change meanwhile (rev moved).
DELETE FROM machine_changes WHERE machine_id = @machine_id AND rev = @rev;

-- name: ListMachineAudiences :many
-- Who may see each machine now: its owner, and the people and roles of active grants with VIEW (the rule of
-- ListMachinesVisibleToUser). Administrators are added by Portal. Removed machines have no row.
SELECT m.id AS machine_id,
       m.owner_user_id,
       COALESCE(array_agg(DISTINCT g.grantee_user_id) FILTER (WHERE g.grantee_user_id IS NOT NULL), '{}')::uuid[] AS user_ids,
       COALESCE(array_agg(DISTINCT g.grantee_role_id) FILTER (WHERE g.grantee_role_id IS NOT NULL), '{}')::uuid[] AS role_ids
FROM machines m
LEFT JOIN machine_grants g
       ON g.machine_id = m.id
      AND g.revoked_at IS NULL
      AND (g.expires_at IS NULL OR g.expires_at > now())
      AND 'VIEW' = ANY (g.permissions)
WHERE m.id = ANY (@machine_ids::uuid[])
GROUP BY m.id;
