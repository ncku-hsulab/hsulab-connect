-- +goose Up
-- admin_removed (PROTOCOL.md 12.28): a user who stops being a trusted administrator. The relay cuts their open streams
-- under the "admin" pseudo-grant at once and pushes the directory proof to the daemons. It is global (no machine) and
-- names its user. It is recorded and cleared in the same transaction: it is an event, not a state to replay.
-- The unnamed checks of 00040 that list kinds are replaced by named ones.
-- +goose StatementBegin
DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'access_changes'::regclass AND contype = 'c'
          AND (pg_get_constraintdef(oid) LIKE '%machine_removed%' OR pg_get_constraintdef(oid) LIKE '%user_disabled%')
    LOOP
        EXECUTE format('ALTER TABLE access_changes DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;
-- +goose StatementEnd
ALTER TABLE access_changes ADD CONSTRAINT access_changes_kind_known CHECK (kind IN (
    'device_key', 'session_key', 'grant_revoked', 'grant_expired', 'user_disabled', 'admin_removed', 'machine_removed',
    'disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server',
    'remove_grantee_account'));
ALTER TABLE access_changes ADD CONSTRAINT access_changes_user_kinds_name_user
    CHECK (kind NOT IN ('user_disabled', 'admin_removed') OR user_id IS NOT NULL);
ALTER TABLE access_changes ADD CONSTRAINT access_changes_global_kinds
    CHECK (kind NOT IN ('device_key', 'session_key', 'user_disabled', 'admin_removed') OR machine_id IS NULL);
ALTER TABLE access_changes ADD CONSTRAINT access_changes_machine_kinds
    CHECK (kind IN ('device_key', 'session_key', 'user_disabled', 'admin_removed') OR machine_id IS NOT NULL);

-- The local account an SSH session logged in as, from the tunnel's StreamHeader.ssh_account (relay session report). The
-- activity list shows it, so an owner sees which account an administrator used. Null for tunnels from older clients.
ALTER TABLE machine_sessions ADD COLUMN account text CHECK (account IS NULL OR account ~ '^[a-z_][a-z0-9_-]{0,31}$');

-- +goose Down
ALTER TABLE machine_sessions DROP COLUMN account;
DELETE FROM access_changes WHERE kind = 'admin_removed';
ALTER TABLE access_changes DROP CONSTRAINT access_changes_kind_known;
ALTER TABLE access_changes DROP CONSTRAINT access_changes_user_kinds_name_user;
ALTER TABLE access_changes DROP CONSTRAINT access_changes_global_kinds;
ALTER TABLE access_changes DROP CONSTRAINT access_changes_machine_kinds;
ALTER TABLE access_changes ADD CHECK (kind IN ('device_key', 'session_key', 'grant_revoked', 'grant_expired', 'user_disabled',
    'machine_removed', 'disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins',
    'disable_shared_server', 'remove_grantee_account'));
ALTER TABLE access_changes ADD CHECK (kind <> 'user_disabled' OR user_id IS NOT NULL);
ALTER TABLE access_changes ADD CHECK (kind NOT IN ('device_key', 'session_key', 'user_disabled') OR machine_id IS NULL);
ALTER TABLE access_changes ADD CHECK (kind IN ('device_key', 'session_key', 'user_disabled') OR machine_id IS NOT NULL);
