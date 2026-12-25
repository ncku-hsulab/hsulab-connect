-- name: GetMachine :one
SELECT * FROM machines WHERE id = @id;

-- name: LockMachine :one
-- Serializes a reduction with a policy acceptance on the same machine, so feed order is acceptance order (12.20).
-- NO KEY: it must not wait for a transaction that only refers to the machine and may hold a grant this one needs.
SELECT id FROM machines WHERE id = @id FOR NO KEY UPDATE;

-- name: GetMachineByName :one
SELECT * FROM machines WHERE name = @name;

-- name: GetMachineByKeyFingerprint :one
SELECT * FROM machines WHERE key_fingerprint = @key_fingerprint;

-- name: ListAllMachines :many
SELECT * FROM machines ORDER BY name;

-- name: InsertMachine :one
INSERT INTO machines (id, name, kind, owner_user_id, public_key, key_fingerprint, policy_version, policy_head_hash, policy_envelope, noise_key)
VALUES (@id, @name, @kind, @owner_user_id, @public_key, @key_fingerprint, @policy_version, @policy_head_hash, @policy_envelope, @noise_key)
RETURNING *;

-- name: UpdateMachinePolicy :one
-- Compare-and-set on the current version: zero rows means a 409 conflict.
UPDATE machines
SET policy_version = @next_version,
    policy_head_hash = @head_hash,
    policy_envelope = @envelope,
    updated_at = now()
WHERE id = @id AND policy_version = @expected_version
RETURNING *;

-- name: UpdateMachineInventory :execrows
-- Written only when the inventory actually changed.
UPDATE machines
SET hostname = @hostname,
    os = @os,
    arch = @arch,
    daemon_version = @daemon_version,
    inventory = @inventory,
    inventory_hash = @inventory_hash,
    addresses = @addresses,
    updated_at = now()
WHERE id = @id AND inventory_hash IS DISTINCT FROM @inventory_hash;

-- name: SetMachineOnlineState :execrows
-- Presence is batched from relay memory; only real transitions reach Postgres: online or offline,
-- or a carrier switch while online (QUIC <-> TCP). last_online_at is when it came online while it
-- is online, and when it was last seen online once it is offline.
UPDATE machines
SET transport = CASE WHEN @online::boolean THEN @transport ELSE NULL END,
    last_online_at = CASE WHEN online IS DISTINCT FROM @online THEN now() ELSE last_online_at END,
    online = @online
WHERE id = @id
  AND (online IS DISTINCT FROM @online
       OR (@online::boolean AND transport IS DISTINCT FROM @transport));

-- name: SetMachineDaemonInfo :execrows
-- The daemon's version and OS from its Hello, written when they change.
UPDATE machines
SET daemon_version = @daemon_version, os = @os, updated_at = now()
WHERE id = @id AND (daemon_version IS DISTINCT FROM @daemon_version OR os IS DISTINCT FROM @os);

-- name: SetMachinePendingCommand :execrows
UPDATE machines
SET pending_command = @pending_command, updated_at = now()
WHERE id = @id;

-- name: DeleteMachine :execrows
DELETE FROM machines WHERE id = @id;

-- name: DeleteMachineServices :exec
DELETE FROM machine_services WHERE machine_id = @machine_id;

-- name: InsertMachineService :exec
INSERT INTO machine_services (machine_id, name, protocol, port, public_route)
VALUES (@machine_id, @name, @protocol, @port, @public_route);

-- name: ListMachineServices :many
SELECT * FROM machine_services WHERE machine_id = @machine_id ORDER BY name;

-- name: ListActiveLocalAccountsForMachine :many
SELECT * FROM machine_local_accounts WHERE machine_id = @machine_id AND removed_at IS NULL ORDER BY username;

-- name: UpdateMachineName :execrows
UPDATE machines SET name = @name, updated_at = now() WHERE id = @id;

-- name: InsertMachineAlias :exec
INSERT INTO machine_aliases (old_name, machine_id) VALUES (@old_name, @machine_id)
ON CONFLICT (old_name) DO UPDATE SET machine_id = EXCLUDED.machine_id, renamed_at = now();

-- name: GetMachineAliasTarget :one
-- An alias is valid for 30 days after the rename.
SELECT machine_id FROM machine_aliases WHERE old_name = @old_name AND renamed_at > now() - interval '30 days';

-- name: DeleteMachineAliasesBefore :execrows
DELETE FROM machine_aliases WHERE renamed_at < @cutoff;

-- name: ClearPendingCommand :execrows
-- CommandResult clears the pending command only when it names that command.
UPDATE machines SET pending_command = NULL, updated_at = now()
WHERE id = @id AND pending_command->>'id' = CAST(@command_id AS text);

-- name: SetHostKeys :execrows
UPDATE machines SET host_keys = @host_keys, host_keys_envelope = @host_keys_envelope, host_keys_at = now() WHERE id = @id;

-- name: SetAppliedPolicyVersion :execrows
UPDATE machines SET applied_policy_version = @version
WHERE id = @id AND policy_version = @version AND (applied_policy_version IS NULL OR applied_policy_version < @version);

-- name: ListPendingCommandMachines :many
SELECT * FROM machines WHERE pending_command IS NOT NULL;

-- name: ListMachinesOwnedBy :many
SELECT * FROM machines WHERE owner_user_id = @owner_user_id AND disabled_at IS NULL ORDER BY name;

-- name: ListMachineServicesForMachines :many
SELECT * FROM machine_services WHERE machine_id = ANY(@machine_ids::uuid[]) ORDER BY machine_id, name;

-- name: ListActiveGrantsForMachineAndGrantee :many
SELECT * FROM machine_grants WHERE machine_id = @machine_id AND grantee_user_id = @user_id AND revoked_at IS NULL;

-- name: SetMachineInventory :execrows
-- Written only when the inventory hash changed (relay inventory reports).
UPDATE machines SET inventory = @inventory, inventory_hash = @inventory_hash, updated_at = now()
WHERE id = @id AND inventory_hash IS DISTINCT FROM @inventory_hash;

-- name: SetMachineAutoUpdate :execrows
UPDATE machines SET auto_update = @auto_update, updated_at = now() WHERE id = @id;

-- name: UpsertRelayHeartbeat :exec
-- The relay posts every 10 s; relayHealthy allows 60 s. Writing at most every 25 s keeps it well inside that window
-- and saves two of every three writes.
INSERT INTO relay_heartbeat (id, seen_at) VALUES (1, now())
ON CONFLICT (id) DO UPDATE SET seen_at = EXCLUDED.seen_at
WHERE relay_heartbeat.seen_at < EXCLUDED.seen_at - interval '25 seconds';

-- name: GetRelayHeartbeat :one
SELECT seen_at FROM relay_heartbeat WHERE id = 1;

-- name: UpsertLocalAccount :exec
-- A ledger report (hsulabd) names every account it created. A reported account is active again.
INSERT INTO machine_local_accounts (machine_id, username, for_user_id, created_at, groups, home_bytes, reported_at)
VALUES (@machine_id, @username, @for_user_id, @created_at, @groups, @home_bytes, now())
ON CONFLICT (machine_id, username) DO UPDATE
SET for_user_id = EXCLUDED.for_user_id, created_at = EXCLUDED.created_at, groups = EXCLUDED.groups,
    home_bytes = EXCLUDED.home_bytes, reported_at = now(), removed_at = NULL;

-- name: RetireLocalAccountsNotIn :execrows
-- Accounts missing from the latest full ledger report are gone from the machine.
UPDATE machine_local_accounts SET removed_at = now()
WHERE machine_id = @machine_id AND removed_at IS NULL AND NOT (username = ANY(@keep::text[]));

-- name: InsertPolicyVersion :exec
INSERT INTO machine_policy_versions (machine_id, version, head_hash, signer_key_id, uploaded_by_user_id, envelope, issued_at)
VALUES (@machine_id, @version, @head_hash, @signer_key_id, @uploaded_by_user_id, @envelope, @issued_at)
ON CONFLICT (machine_id, version) DO NOTHING;

-- name: ListPolicyVersions :many
SELECT * FROM machine_policy_versions
WHERE machine_id = @machine_id AND (@before::bigint = 0 OR version < @before::bigint)
ORDER BY version DESC
LIMIT @max_rows;

-- name: ListPolicyVersionsAfter :many
-- The versions a machine missed while it was offline, oldest first (GET /internal/policy-versions).
SELECT version, envelope FROM machine_policy_versions
WHERE machine_id = @machine_id AND version > @after
ORDER BY version
LIMIT @max_rows;

-- name: InsertAccountRemovalDocument :execrows
-- A removal is single use, by its payload hash and by its removalId: zero rows means it was already accepted.
INSERT INTO machine_account_removals (document_hash, machine_id, uploaded_by_user_id, removal_id, expires_at)
VALUES (@document_hash, @machine_id, @uploaded_by_user_id, @removal_id, @expires_at)
ON CONFLICT DO NOTHING;

-- name: GetAccountRemoval :one
SELECT * FROM machine_account_removals WHERE machine_id = @machine_id AND removal_id = @removal_id;

-- name: SetAccountRemovalResult :execrows
-- Only a queued removal takes a result; a later report for the same removalId changes nothing.
UPDATE machine_account_removals
SET status = @status, result_code = @result_code, result_at = now()
WHERE machine_id = @machine_id AND removal_id = @removal_id AND status = 'queued';

-- name: DeleteAccountRemovalDocumentsBefore :execrows
DELETE FROM machine_account_removals WHERE created_at < @cutoff;

-- name: UpsertServiceMount :exec
INSERT INTO user_service_mounts (user_id, machine_id, service, enabled, updated_at)
VALUES (@user_id, @machine_id, @service, @enabled, now())
ON CONFLICT (user_id, machine_id, service) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now();

-- name: ListServiceMountsForUser :many
SELECT * FROM user_service_mounts WHERE user_id = @user_id;

-- name: UpsertMachineSession :exec
INSERT INTO machine_sessions (id, machine_id, user_id, device_key_id, grant_id, kind, service, started_at, ended_at, bytes_in, bytes_out, account)
VALUES (@id, @machine_id, @user_id, @device_key_id, @grant_id, @kind, @service, @started_at, @ended_at, @bytes_in, @bytes_out, @account)
ON CONFLICT (id) DO UPDATE SET ended_at = EXCLUDED.ended_at, bytes_in = EXCLUDED.bytes_in,
    bytes_out = EXCLUDED.bytes_out, reported_at = now();

-- name: ListMachineSessions :many
-- Newest first. The cursor is the started_at and id of the last row of the previous page.
SELECT * FROM machine_sessions
WHERE machine_id = @machine_id
  AND (@kind::text = '' OR kind = @kind::text)
  AND (@has_cursor::boolean = false OR (started_at, id) < (@cursor_started_at::timestamptz, @cursor_id::uuid))
ORDER BY started_at DESC, id DESC
LIMIT @max_rows;

-- name: DeleteMachineSessionsBefore :execrows
DELETE FROM machine_sessions WHERE started_at < @cutoff;

-- name: DeleteMachineSessionsOverCap :execrows
-- Keeps each machine's newest @keep rows: a busy service (one row per connection) cannot grow
-- the table without bound inside the 30-day window.
DELETE FROM machine_sessions s
USING (
  SELECT id FROM (
    SELECT id, row_number() OVER (PARTITION BY machine_id ORDER BY started_at DESC, id DESC) AS n
    FROM machine_sessions
  ) ranked
  WHERE n > @keep::bigint
) old
WHERE s.id = old.id;

-- name: ListActiveGrantsBoundOrSignedByKey :many
-- Grants bound to a member's device key, or introduced (signed) by the member with it, that are still in force.
SELECT * FROM machine_grants
WHERE revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
  AND (device_key_id = @device_key_id OR (introduced_by_user_id = @user_id AND introduced_by_key_id = @key_id))
ORDER BY machine_id, id;

-- name: SearchActiveDirectoryUsers :many
-- People search for pickers: ACTIVE users only, matched on username or display name.
SELECT * FROM directory_users
WHERE status = 'ACTIVE'
  AND (username ILIKE @pattern OR name ILIKE @pattern)
ORDER BY username
LIMIT @max_rows;

-- name: ListQueuedAccountRemovalFeedItems :many
-- Snapshot: the feed item of every removal still queued and inside its window (PROTOCOL.md 12.1a, T-B3
-- follow-ups). The item carries the signed envelope, so a relay restart rebuilds the queue from current state.
SELECT f.machine_id, f.payload
FROM feed_items f
JOIN machine_account_removals r
  ON r.machine_id = f.machine_id AND r.removal_id::text = f.payload->>'removalId'
WHERE f.kind = 'account_removal' AND r.status = 'queued' AND r.expires_at > now()
ORDER BY f.seq;

-- name: SetMachineAddresses :execrows
-- The daemon's own addresses from presence (PROTOCOL.md 6, P5). Written only when they change; the caller
-- queues machine.addresses_changed when a row was written.
UPDATE machines SET addresses = @addresses, updated_at = now()
WHERE id = @id AND addresses IS DISTINCT FROM @addresses;

-- name: ListMachinePolicyVersions :many
-- Machines with an accepted policy, for the services resync (PROTOCOL.md 6, P5).
SELECT id, policy_version, owner_user_id FROM machines WHERE policy_version > 0 ORDER BY id;

-- name: SetMachineSshdStatus :execrows
-- Written on every sshd_status report; the daemon sends one only when the status changes.
UPDATE machines SET sshd_status = @sshd_status, sshd_status_at = @at WHERE id = @id;

-- name: SetMachineAuthority :one
-- Applied with an accepted change of authority (PROTOCOL.md 12.1b), in the same transaction as its policy version.
UPDATE machines
SET kind = $2,
    owner_user_id = $3,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: ListMachineSummaries :many
-- The machine list (GET /machines) in one read: the columns a list item shows, the owner's directory names, the open
-- access requests, the signer users of the current version and whether it lets administrators log in. The stored envelopes stay in the database: only the
-- signers are read out of the policy payload (base64url JCS). @list_all lists every machine (administrators); otherwise
-- the caller's own machines, lab machines (listed to every member, name only) and machines with an active VIEW grant.
SELECT m.id, m.name, m.kind, m.owner_user_id, m.policy_version, m.hostname, m.os, m.arch, m.daemon_version,
       m.last_online_at, m.online, m.transport, m.disabled_at,
       COALESCE(du.name, '')::text AS owner_name, COALESCE(du.username, '')::text AS owner_username,
       (SELECT count(*) FROM pending_decisions r
        WHERE r.kind = 'access_request' AND r.machine_id = m.id AND r.status = 'PENDING' AND r.expires_at > @now)::bigint AS open_requests,
       COALESCE((SELECT array_agg(s->>'userId') FROM jsonb_array_elements(doc.policy->'signers') s), '{}')::text[] AS signer_user_ids,
       COALESCE((doc.policy->'ssh'->>'enabled')::boolean AND jsonb_array_length(doc.policy->'adminsAllowed'->'sshAccounts') > 0, false)::boolean AS admin_logins
FROM machines m
LEFT JOIN directory_users du ON du.id = m.owner_user_id
LEFT JOIN LATERAL (
    -- Version 1 is an enrollment approval bundle: its policy is the embedded genesis (policy.MachinePolicyOf).
    SELECT COALESCE(CASE WHEN raw.doc ->> 'type' = 'hsulab.enrollment-approval/1' THEN raw.doc -> 'genesis' END, raw.doc) AS policy
    FROM (
        SELECT convert_from(decode(rpad(translate(env.payload, '-_', '+/'), ((length(env.payload) + 3) / 4) * 4, '='), 'base64'), 'UTF8')::jsonb AS doc
        FROM (SELECT convert_from(m.policy_envelope, 'UTF8')::jsonb ->> 'payload' AS payload) env
        WHERE m.policy_envelope IS NOT NULL
    ) raw
) doc ON true
WHERE @list_all::boolean
   OR m.owner_user_id = @user_id
   OR m.kind = 'LAB'
   OR EXISTS (
        SELECT 1 FROM machine_grants g
        WHERE g.machine_id = m.id
          AND g.revoked_at IS NULL
          AND (g.expires_at IS NULL OR g.expires_at > now())
          AND 'VIEW' = ANY (g.permissions)
          AND (
                g.grantee_user_id = @user_id
             OR g.grantee_role_id = ANY (@role_ids::uuid[])
          )
   )
ORDER BY m.name;
