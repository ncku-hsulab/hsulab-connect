-- name: DeleteSentMachineChange :execrows
-- Removes a machine change (bridge_outbox channel machine_change) once Portal took it, unless a newer change merged into
-- it meanwhile (the payload moved).
DELETE FROM bridge_outbox WHERE id = @id AND channel = 'machine_change' AND payload = @payload;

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
