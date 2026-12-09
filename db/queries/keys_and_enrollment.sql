-- name: InsertDeviceKey :one
-- Appends to the live chain (the newest generation of the user).
INSERT INTO user_device_keys (user_id, kind, public_key, credential_id, label, signed_by_id, signature, chain_seq, link_envelope, chain_generation)
VALUES (@user_id, @kind, @public_key, @credential_id, @label, @signed_by_id, @signature, @chain_seq, @link_envelope,
        (SELECT COALESCE(MAX(g.chain_generation), 0) FROM user_device_keys g WHERE g.user_id = @user_id))
RETURNING *;

-- name: InsertDeviceKeyInGeneration :one
-- Starts a generation (chain reset): the root of the new chain, at an explicit generation.
INSERT INTO user_device_keys (user_id, kind, public_key, credential_id, label, signed_by_id, signature, chain_seq, link_envelope, chain_generation)
VALUES (@user_id, @kind, @public_key, @credential_id, @label, @signed_by_id, @signature, @chain_seq, @link_envelope, @chain_generation)
RETURNING *;

-- name: NewestChainGeneration :one
SELECT COALESCE(MAX(chain_generation), 0)::integer FROM user_device_keys WHERE user_id = @user_id;

-- name: GetDeviceKey :one
SELECT * FROM user_device_keys WHERE id = @id;

-- name: ListDeviceKeysForUser :many
-- The live chain: the newest generation only. Older generations were replaced by a chain reset.
SELECT k.* FROM user_device_keys k
WHERE k.user_id = @user_id
  AND k.chain_generation = (SELECT COALESCE(MAX(g.chain_generation), 0) FROM user_device_keys g WHERE g.user_id = @user_id)
ORDER BY k.chain_seq;

-- name: ListDeviceKeysForUserAllGenerations :many
SELECT * FROM user_device_keys WHERE user_id = @user_id ORDER BY chain_generation, chain_seq;

-- name: ListUserIDsByKeyHashes :many
-- Maps key IDs (hex SHA-256 of the public key) to the owning users of active chain entries.
SELECT DISTINCT user_id FROM user_device_keys
WHERE revoked_at IS NULL AND encode(sha256(public_key), 'hex') = ANY(@key_hashes::text[]);

-- name: ListAutomationSignerKeys :many
-- The live chain keys among key_hashes (hex SHA-256 of the public key) that belong to automation accounts
-- (directory_users.automation). An upload they signed queues connect.automation_signed (PROTOCOL.md 6, P3).
SELECT k.user_id, k.label, encode(sha256(k.public_key), 'hex')::text AS key_hash
FROM user_device_keys k
JOIN directory_users u ON u.id = k.user_id
WHERE u.automation AND k.revoked_at IS NULL AND encode(sha256(k.public_key), 'hex') = ANY(@key_hashes::text[])
ORDER BY k.user_id, k.chain_generation, k.chain_seq;

-- name: RevokeDeviceKey :one
-- A revocation stores its signed hsulab.key-revocation/1 envelope, or the reason it has none (migration 00033).
UPDATE user_device_keys
SET revoked_at = now(),
    revoked_at_chain_seq = @revoked_at_chain_seq,
    revocation_envelope = @revocation_envelope,
    revocation_unsigned_reason = @revocation_unsigned_reason
WHERE id = @id AND user_id = @user_id AND revoked_at IS NULL
RETURNING *;

-- name: AttachRevocationDocument :execrows
-- Stores a signed hsulab.key-revocation/1 document for a revocation that has none (legacy, directory, reset). The reason is
-- cleared: the row is then a signed revocation.
UPDATE user_device_keys
SET revocation_envelope = @revocation_envelope,
    revocation_unsigned_reason = NULL
WHERE id = @id AND revoked_at IS NOT NULL AND revocation_envelope IS NULL;

-- name: ListCurrentChainRoots :many
-- Each user's current chain root: the root row of the newest chain generation. Pushed to Portal (chainRoots), which signs
-- it into the directory snapshot; a daemon accepts a chain only when its root is this one (restrictive filter).
SELECT k.user_id, k.public_key, k.chain_generation
FROM user_device_keys k
WHERE k.chain_seq = 0
  AND k.chain_generation = (SELECT max(g.chain_generation) FROM user_device_keys g WHERE g.user_id = k.user_id)
ORDER BY k.user_id;

-- name: ListRevokedDeviceKeys :many
-- Revoked device keys (carried-over rows are not revocations, see CarryDeviceKey), in chain order per user.
SELECT * FROM user_device_keys
WHERE revoked_at IS NOT NULL AND NOT carried_over
ORDER BY user_id, chain_generation, chain_seq;

-- name: LockAdminRoster :exec
-- Serializes roster versions with device-key revocations (transaction-scoped advisory lock).
SELECT pg_advisory_xact_lock(hashtext('admin_roster'));

-- name: CarryDeviceKey :one
-- Closes a key's row in the generation a reset replaces when the same key roots the new generation. It is not a
-- revocation: no feed item announces it, and the key stays trusted through its new row.
UPDATE user_device_keys
SET revoked_at = now(),
    revoked_at_chain_seq = @revoked_at_chain_seq,
    carried_over = true,
    revocation_unsigned_reason = 'carried'
WHERE id = @id AND user_id = @user_id AND revoked_at IS NULL
RETURNING *;

-- name: DeviceKeyEverRevoked :one
-- Whether this public key was ever revoked in any of the user's generations (announced on the global feed, so
-- every daemon refuses it from then on). A row closed by carrying the key into a new generation does not count.
SELECT EXISTS (
    SELECT 1 FROM user_device_keys
    WHERE user_id = @user_id AND public_key = @public_key AND revoked_at IS NOT NULL AND NOT carried_over
);

-- name: ListRetiredDeviceKeys :many
-- Every key of the user that was revoked in any generation (not carried over): relays and daemons refuse these by
-- key ID, so the dashboard shows them as 已停止簽署 and never offers them as a new root.
SELECT DISTINCT public_key FROM user_device_keys
WHERE user_id = @user_id AND revoked_at IS NOT NULL AND NOT carried_over;

-- name: InsertMachineEnrollment :one
INSERT INTO machine_enrollments (id, user_id, code_hash, public_key, name, kind, expires_at)
VALUES (@id, @user_id, @code_hash, @public_key, @name, @kind, @expires_at)
RETURNING *;

-- name: GetMachineEnrollment :one
SELECT * FROM machine_enrollments WHERE id = @id;

-- name: GetMachineEnrollmentByCodeHash :one
SELECT * FROM machine_enrollments WHERE code_hash = @code_hash;

-- name: ConsumeMachineEnrollment :execrows
-- Enrollment is single use and must still be inside its 10 minute window.
UPDATE machine_enrollments
SET consumed_at = now(), machine_id = @machine_id
WHERE id = @id AND consumed_at IS NULL AND expires_at > now();

-- name: DeleteEnrollmentsExpiredBefore :execrows
DELETE FROM machine_enrollments WHERE expires_at < @cutoff;

-- name: InsertJoinToken :one
INSERT INTO join_tokens (issued_by_user_id, signed_by_device_key_id, token_hash, kind, max_uses, document, signature, expires_at)
VALUES (@issued_by_user_id, @signed_by_device_key_id, @token_hash, @kind, @max_uses, @document, @signature, @expires_at)
RETURNING *;

-- name: ListJoinTokensForIssuer :many
SELECT * FROM join_tokens WHERE issued_by_user_id = @issued_by_user_id ORDER BY created_at DESC LIMIT 200;

-- name: DeleteJoinTokensExpiredBefore :execrows
DELETE FROM join_tokens WHERE expires_at < @cutoff;

-- name: InsertMachineEnrollmentMethodA :one
-- Method A (device code on the machine): no user yet, poll secret hash and Noise key stored.
INSERT INTO machine_enrollments (id, user_id, code_hash, public_key, name, kind, expires_at, method, poll_hash, noise_key,
    requester_hostname, requester_os, requester_ip)
VALUES (@id, NULL, @code_hash, @public_key, @name, @kind, @expires_at, 'A', @poll_hash, @noise_key,
    sqlc.narg('requester_hostname'), sqlc.narg('requester_os'), sqlc.narg('requester_ip'))
RETURNING *;

-- name: StoreEnrollmentApproval :execrows
UPDATE machine_enrollments
SET approved_by_user_id = @approved_by_user_id, genesis_policy = @genesis_policy,
    signer_chain_fingerprint = @signer_chain_fingerprint
WHERE id = @id AND consumed_at IS NULL;

-- name: GetJoinTokenByHash :one
SELECT * FROM join_tokens WHERE token_hash = @token_hash;

-- name: IncrementJoinTokenUses :execrows
-- Counts one redemption. Zero rows means revoked, expired or used up.
UPDATE join_tokens SET uses = uses + 1
WHERE id = @id AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses;

-- name: SetEnrollmentJoinToken :exec
UPDATE machine_enrollments SET join_token_id = @join_token_id WHERE id = @id;

-- name: SetDirectoryUserAdmin :exec
UPDATE directory_users SET admin = @admin WHERE id = @id;

-- name: GetJoinToken :one
SELECT * FROM join_tokens WHERE id = @id;

-- name: ListActiveCLIDeviceKeys :many
-- Ed25519 CLI device keys that may still sign links (feed user_chain items for the relay).
SELECT * FROM user_device_keys WHERE kind = 'CLI' AND revoked_at IS NULL ORDER BY user_id, chain_generation, chain_seq;

-- name: LockDeviceChain :exec
-- Serializes appends to one user's chain for the rest of the transaction, so two links cannot take the
-- same chain position (PROTOCOL.md 12.1a, chain positions).
SELECT pg_advisory_xact_lock(hashtextextended(@user_id::text, 0));

-- name: SetEnrollmentNoiseKey :exec
-- Method B carries the machine's Noise key at creation, so the MACHINE link can be checked at approval.
UPDATE machine_enrollments SET noise_key = @noise_key WHERE id = @id;

-- name: GetApprovalBundleOfMachine :one
-- The enrollment approval bundle (hsulab.enrollment-approval/1) that created the machine, exactly as stored.
-- The newest one wins; a machine has one enrollment.
SELECT genesis_policy FROM machine_enrollments
WHERE machine_id = @machine_id AND genesis_policy IS NOT NULL
ORDER BY created_at DESC LIMIT 1;
