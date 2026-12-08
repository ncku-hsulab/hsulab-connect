-- name: ListMachineInfoMetrics :many
SELECT id, name, kind, owner_user_id
FROM machines
ORDER BY id;

-- name: ListUserInfoMetrics :many
SELECT id, username
FROM directory_users
WHERE id IN (
    SELECT user_id FROM machine_sessions
    WHERE user_id IS NOT NULL AND COALESCE(ended_at, started_at) >= @cutoff
) OR id = ANY(@active_user_ids::uuid[])
  OR id IN (SELECT owner_user_id FROM machines)
ORDER BY id;

-- name: ListRouteInfoMetrics :many
SELECT route_id, machine_id, host
FROM directory_machine_routes
ORDER BY route_id;
