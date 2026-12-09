-- +goose Up
-- AccessView computed on read (PROTOCOL.md 12.17). connect-api no longer stores each owner's view and no longer appends the
-- views to the feed. It computes a view when the relay asks for it (GET /internal/access-views) and caches it under the
-- inputs version: the seq of the newest access_view feed item. The items carry no view, only {}: triggers append one per
-- transaction that changes an input of any view (machines, grants, services, local accounts, mount preferences, the
-- directory, chain roots, access changes, enrollments). The relay asks again for the views of its online owners when one
-- arrives.
-- View versions are now feed seqs. A daemon ignores a view older than the one it holds, so the feed seq first moves past
-- every version handed out before.
SELECT setval(pg_get_serial_sequence('feed_items', 'seq'),
              GREATEST(COALESCE(pg_sequence_last_value(pg_get_serial_sequence('feed_items', 'seq')), 1),
                       (SELECT last_value FROM access_view_version),
                       (SELECT COALESCE(MAX(version), 1) FROM access_view_state)));
DROP TABLE access_view_state;
DROP SEQUENCE access_view_version;
DELETE FROM feed_items WHERE kind = 'access_view';
CREATE INDEX feed_items_access_view_idx ON feed_items (seq) WHERE kind = 'access_view';

-- +goose StatementBegin
CREATE FUNCTION connect_note_access_view() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- One item per transaction, however many rows it changes.
  IF current_setting('connect.access_view_noted', true) IS DISTINCT FROM txid_current()::text THEN
    PERFORM set_config('connect.access_view_noted', txid_current()::text, true);
    INSERT INTO feed_items (kind, payload) VALUES ('access_view', '{}');
  END IF;
  RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER connect_access_view_machines AFTER INSERT OR DELETE ON machines
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_machines_update AFTER UPDATE ON machines
    FOR EACH ROW WHEN ((OLD.owner_user_id, OLD.kind, OLD.name, OLD.noise_key, OLD.policy_version, OLD.policy_envelope, OLD.disabled_at)
                       IS DISTINCT FROM
                       (NEW.owner_user_id, NEW.kind, NEW.name, NEW.noise_key, NEW.policy_version, NEW.policy_envelope, NEW.disabled_at))
    EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_grants AFTER INSERT OR UPDATE OR DELETE ON machine_grants
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_services AFTER INSERT OR UPDATE OR DELETE ON machine_services
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_accounts AFTER INSERT OR DELETE ON machine_local_accounts
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_accounts_update AFTER UPDATE ON machine_local_accounts
    FOR EACH ROW WHEN ((OLD.username, OLD.removed_at) IS DISTINCT FROM (NEW.username, NEW.removed_at))
    EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_mounts AFTER INSERT OR DELETE ON user_service_mounts
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_mounts_update AFTER UPDATE ON user_service_mounts
    FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled)
    EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_directory AFTER INSERT OR DELETE ON directory_users
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_directory_update AFTER UPDATE ON directory_users
    FOR EACH ROW WHEN ((OLD.status, OLD.role_ids, OLD.admin, OLD.passkey_key_ids)
                       IS DISTINCT FROM (NEW.status, NEW.role_ids, NEW.admin, NEW.passkey_key_ids))
    EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_chain_keys AFTER INSERT OR DELETE ON user_device_keys
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_chain_keys_update AFTER UPDATE ON user_device_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS DISTINCT FROM NEW.revoked_at)
    EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_changes AFTER INSERT OR UPDATE ON access_changes
    FOR EACH ROW EXECUTE FUNCTION connect_note_access_view();
CREATE TRIGGER connect_access_view_enrollments AFTER UPDATE ON machine_enrollments
    FOR EACH ROW WHEN ((OLD.machine_id, OLD.genesis_policy) IS DISTINCT FROM (NEW.machine_id, NEW.genesis_policy))
    EXECUTE FUNCTION connect_note_access_view();
-- A first hint, so that a relay that is running asks for the views it holds again.
INSERT INTO feed_items (kind, payload) VALUES ('access_view', '{}');

-- +goose Down
DROP TRIGGER IF EXISTS connect_access_view_enrollments ON machine_enrollments;
DROP TRIGGER IF EXISTS connect_access_view_changes ON access_changes;
DROP TRIGGER IF EXISTS connect_access_view_chain_keys_update ON user_device_keys;
DROP TRIGGER IF EXISTS connect_access_view_chain_keys ON user_device_keys;
DROP TRIGGER IF EXISTS connect_access_view_directory_update ON directory_users;
DROP TRIGGER IF EXISTS connect_access_view_directory ON directory_users;
DROP TRIGGER IF EXISTS connect_access_view_mounts_update ON user_service_mounts;
DROP TRIGGER IF EXISTS connect_access_view_mounts ON user_service_mounts;
DROP TRIGGER IF EXISTS connect_access_view_accounts_update ON machine_local_accounts;
DROP TRIGGER IF EXISTS connect_access_view_accounts ON machine_local_accounts;
DROP TRIGGER IF EXISTS connect_access_view_services ON machine_services;
DROP TRIGGER IF EXISTS connect_access_view_grants ON machine_grants;
DROP TRIGGER IF EXISTS connect_access_view_machines_update ON machines;
DROP TRIGGER IF EXISTS connect_access_view_machines ON machines;
DROP FUNCTION IF EXISTS connect_note_access_view();
DROP INDEX IF EXISTS feed_items_access_view_idx;
DELETE FROM feed_items WHERE kind = 'access_view';
CREATE SEQUENCE access_view_version;
CREATE TABLE access_view_state (
    owner_user_id uuid PRIMARY KEY,
    version       bigint NOT NULL,
    digest        text NOT NULL,
    entries       jsonb NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
