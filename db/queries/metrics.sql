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

-- Live gauges for the scrape listener (api.MetricsHandler). Each reads an index or a small table.

-- name: FeedHeadSeq :one
SELECT COALESCE(max(seq), 0)::bigint AS seq FROM feed_items;

-- name: CountOpenPendingDecisionsByKind :many
SELECT kind, count(*)::bigint AS open
FROM pending_decisions
WHERE status = 'PENDING'
GROUP BY kind
ORDER BY kind;

-- name: BridgeOutboxBacklog :many
SELECT channel, count(*)::bigint AS pending,
       EXTRACT(EPOCH FROM now() - min(created_at))::double precision AS oldest_age_seconds
FROM bridge_outbox
WHERE done_at IS NULL
GROUP BY channel
ORDER BY channel;
