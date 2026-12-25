-- +goose Up
-- A key revocation counts only for the member whose chain or sign-in the key belongs to (PROTOCOL.md 12.35, rule 5): two
-- members may use one key. Every key change therefore names its member. The changes in force get it from the row that was
-- revoked; one key revoked by two members has two rows and two changes, paired in the order they happened.
UPDATE access_changes c
SET user_id = pair.user_id
FROM (
    SELECT change.id, revoked.user_id
    FROM (
        SELECT id, kind, key_id, envelope,
               row_number() OVER (PARTITION BY kind, key_id, envelope ORDER BY server_time, feed_seq) AS n
        FROM access_changes WHERE kind IN ('device_key', 'session_key')
    ) change
    JOIN (
        SELECT kind, key_id, envelope, user_id,
               row_number() OVER (PARTITION BY kind, key_id, envelope ORDER BY revoked_at, user_id) AS n
        FROM (
            SELECT 'device_key' AS kind, 'sha256:' || encode(sha256(public_key), 'hex') AS key_id,
                   revocation_envelope AS envelope, user_id, revoked_at
            FROM user_device_keys WHERE revoked_at IS NOT NULL AND NOT carried_over
            UNION ALL
            SELECT 'session_key', key_id, NULL, user_id, revoked_at FROM session_keys WHERE revoked_at IS NOT NULL
            UNION ALL
            SELECT 'session_key', key_id, NULL, user_id, revoked_at FROM terminal_keys WHERE revoked_at IS NOT NULL
        ) rows
    ) revoked ON revoked.kind = change.kind AND revoked.key_id = change.key_id AND revoked.n = change.n
        AND revoked.envelope IS NOT DISTINCT FROM change.envelope
) pair
WHERE c.id = pair.id;
-- Retention deletes the rows of expired browser keys. Such a key is not admitted anywhere, so its change says nothing.
DELETE FROM access_changes WHERE kind = 'session_key' AND user_id IS NULL;
ALTER TABLE access_changes ADD CONSTRAINT access_changes_key_member CHECK (kind NOT IN ('device_key', 'session_key') OR user_id IS NOT NULL);

-- The member who signed a grant into a policy, next to the key: a member who revokes a key with its grants ends only the
-- grants they signed with it. A version could be uploaded by another member than its signer, so an old grant gets the
-- member whose chain or browser has the key: the uploader if it is theirs too. A machine key's reset has only an uploader.
ALTER TABLE machine_grants ADD COLUMN introduced_by_user_id uuid;
UPDATE machine_grants g
SET introduced_by_user_id = (
    SELECT COALESCE(signer.user_id, v.uploaded_by_user_id)
    FROM machine_policy_versions v
    LEFT JOIN (
        SELECT user_id, 'sha256:' || encode(sha256(public_key), 'hex') AS key_id FROM user_device_keys WHERE kind <> 'MACHINE'
        UNION
        SELECT user_id, key_id FROM session_keys
    ) signer ON signer.key_id = v.signer_key_id
    WHERE v.machine_id = g.machine_id AND v.signer_key_id = g.introduced_by_key_id
    ORDER BY v.version, (signer.user_id = v.uploaded_by_user_id) DESC, signer.user_id LIMIT 1
)
WHERE g.introduced_by_key_id IS NOT NULL;

-- +goose Down
ALTER TABLE machine_grants DROP COLUMN introduced_by_user_id;
ALTER TABLE access_changes DROP CONSTRAINT access_changes_key_member;
