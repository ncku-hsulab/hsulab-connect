-- +goose Up
-- hsulabd trusts only the Portal key set it fetches from the Portal origin over TLS (PROTOCOL.md 12.22). Portal key
-- pins, their feed items and the directory_status report that asked for a re-pin are removed.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION connect_machine_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM connect_note_machine_change(OLD.id, 'removed', ARRAY[OLD.owner_user_id], NULL);
    RETURN NULL;
  END IF;
  IF (OLD.online, OLD.transport, OLD.last_online_at, OLD.daemon_version, OLD.hostname, OLD.os, OLD.arch,
      OLD.inventory_hash, OLD.addresses, OLD.pending_command, OLD.auto_update, OLD.disabled_at, OLD.name,
      OLD.kind, OLD.host_keys_at, OLD.sshd_status)
     IS DISTINCT FROM
     (NEW.online, NEW.transport, NEW.last_online_at, NEW.daemon_version, NEW.hostname, NEW.os, NEW.arch,
      NEW.inventory_hash, NEW.addresses, NEW.pending_command, NEW.auto_update, NEW.disabled_at, NEW.name,
      NEW.kind, NEW.host_keys_at, NEW.sshd_status) THEN
    PERFORM connect_note_machine_change(NEW.id, 'state', NULL, NULL);
  END IF;
  IF (OLD.policy_version, OLD.applied_policy_version) IS DISTINCT FROM (NEW.policy_version, NEW.applied_policy_version) THEN
    PERFORM connect_note_machine_change(NEW.id, 'policy', NULL, NULL);
  END IF;
  IF OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id THEN
    PERFORM connect_note_machine_change(NEW.id, 'access', ARRAY[OLD.owner_user_id], NULL);
  END IF;
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
ALTER TABLE machines DROP COLUMN directory_trusted, DROP COLUMN directory_kid;
DROP TABLE machine_portal_key_pins;
DELETE FROM feed_items WHERE kind = 'portal_key_pin';
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'access_change', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'machine_settings', 'account_removal', 'account_confirm', 'terminal_key'));

-- +goose Down
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'access_change', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));
CREATE TABLE machine_portal_key_pins (
    machine_id          uuid PRIMARY KEY REFERENCES machines (id) ON DELETE CASCADE,
    issued_at           timestamptz NOT NULL,
    document            bytea NOT NULL,
    uploaded_by_user_id uuid NOT NULL,
    updated_at          timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE machines ADD COLUMN directory_trusted boolean NOT NULL DEFAULT true, ADD COLUMN directory_kid text;
