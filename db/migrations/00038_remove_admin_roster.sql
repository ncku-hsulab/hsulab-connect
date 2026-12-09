-- +goose Up
-- The signed administrator roster is removed (protocol v0.14.0). Administrators are Portal's directory administrators
-- (directory_users.admin, see internal/adminset). The roster tables, their guards, the roster feed kind and the co-sign
-- notifications go. The wake-ups of device-key revocations and chain roots stay, on the topic portal_sync. Old migrations
-- are not edited.

-- A signed device-key revocation names rosterVersion. Protocol v0.14.0 decodes strictly and refuses that field, so no stored
-- envelope verifies any more. The row keeps its position, so Connect still treats the key as revoked. The envelope is
-- dropped and the row is marked superseded. Connect no longer delivers it (only signed documents are delivered), so a
-- daemon learns it again only when a v0.14.0 document is attached. See docs/PROTOCOL.md.
ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_unsigned_reason_check;
UPDATE user_device_keys SET revocation_envelope = NULL, revocation_unsigned_reason = 'superseded' WHERE revocation_envelope IS NOT NULL;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_unsigned_reason_check CHECK (
    revocation_unsigned_reason IN ('legacy', 'directory', 'reset', 'carried', 'superseded')
);

DROP TRIGGER IF EXISTS connect_wake_device_revocation ON user_device_keys;
DROP TRIGGER IF EXISTS connect_wake_chain_root ON user_device_keys;
DROP TABLE IF EXISTS admin_roster_pending;
DROP TABLE IF EXISTS admin_roster_versions;
DROP FUNCTION IF EXISTS admin_roster_versions_append_only();
DROP FUNCTION IF EXISTS admin_roster_versions_no_truncate();
DROP FUNCTION IF EXISTS connect_wake_admin_roster();

-- The wake of Portal's bridge sender (internal/portalsync). The payload is the topic portal_sync.
-- +goose StatementBegin
CREATE FUNCTION connect_wake_portal_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('connect_wake', 'portal_sync');
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_wake_device_revocation AFTER UPDATE ON user_device_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NOT NEW.carried_over)
    EXECUTE FUNCTION connect_wake_portal_sync();
CREATE TRIGGER connect_wake_chain_root AFTER INSERT ON user_device_keys
    FOR EACH ROW EXECUTE FUNCTION connect_wake_portal_sync();

-- Roster feed items: relays skip unknown kinds, and the snapshot no longer carries the roster.
DELETE FROM feed_items WHERE kind = 'admin_roster';
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));

-- Co-sign notifications of the roster are not sent any more.
DELETE FROM bridge_outbox WHERE starts_with(id, 'connect.admin_roster_cosign:');

-- +goose Down
-- The roster data is not restored. The schema is, so that the migration is reversible.
DROP TRIGGER IF EXISTS connect_wake_device_revocation ON user_device_keys;
DROP TRIGGER IF EXISTS connect_wake_chain_root ON user_device_keys;
DROP FUNCTION IF EXISTS connect_wake_portal_sync();

CREATE TABLE admin_roster_versions (
    version           bigint PRIMARY KEY CHECK (version >= 1),
    hash              text NOT NULL UNIQUE CHECK (char_length(hash) BETWEEN 1 AND 200),
    envelope          bytea NOT NULL,
    issued_at         timestamptz NOT NULL,
    signer_user_id    uuid NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE admin_roster_pending (
    id          smallint PRIMARY KEY CHECK (id = 1),
    version     bigint NOT NULL CHECK (version >= 1),
    envelope    bytea NOT NULL,
    created_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- +goose StatementBegin
CREATE FUNCTION connect_wake_admin_roster() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('connect_wake', 'admin_roster');
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_wake_device_revocation AFTER UPDATE ON user_device_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NOT NEW.carried_over)
    EXECUTE FUNCTION connect_wake_admin_roster();
CREATE TRIGGER connect_wake_chain_root AFTER INSERT ON user_device_keys
    FOR EACH ROW EXECUTE FUNCTION connect_wake_admin_roster();

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key', 'admin_roster'));

ALTER TABLE user_device_keys DROP CONSTRAINT IF EXISTS user_device_keys_revocation_unsigned_reason_check;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_revocation_unsigned_reason_check CHECK (
    revocation_unsigned_reason IN ('legacy', 'directory', 'reset', 'carried')
);
