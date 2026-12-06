-- +goose Up
-- A new sshd report (00024) is a machine state change for open pages (00023), like host keys.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION connect_machine_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM connect_note_machine_change(OLD.id, 'removed', ARRAY[OLD.owner_user_id], NULL);
    RETURN NULL;
  END IF;
  IF (OLD.online, OLD.transport, OLD.last_online_at, OLD.daemon_version, OLD.hostname, OLD.os, OLD.arch,
      OLD.inventory_hash, OLD.addresses, OLD.pending_command, OLD.auto_update, OLD.disabled_at, OLD.name,
      OLD.kind, OLD.directory_trusted, OLD.host_keys_at, OLD.sshd_status)
     IS DISTINCT FROM
     (NEW.online, NEW.transport, NEW.last_online_at, NEW.daemon_version, NEW.hostname, NEW.os, NEW.arch,
      NEW.inventory_hash, NEW.addresses, NEW.pending_command, NEW.auto_update, NEW.disabled_at, NEW.name,
      NEW.kind, NEW.directory_trusted, NEW.host_keys_at, NEW.sshd_status) THEN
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

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION connect_machine_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM connect_note_machine_change(OLD.id, 'removed', ARRAY[OLD.owner_user_id], NULL);
    RETURN NULL;
  END IF;
  IF (OLD.online, OLD.transport, OLD.last_online_at, OLD.daemon_version, OLD.hostname, OLD.os, OLD.arch,
      OLD.inventory_hash, OLD.addresses, OLD.pending_command, OLD.auto_update, OLD.disabled_at, OLD.name,
      OLD.kind, OLD.directory_trusted, OLD.host_keys_at)
     IS DISTINCT FROM
     (NEW.online, NEW.transport, NEW.last_online_at, NEW.daemon_version, NEW.hostname, NEW.os, NEW.arch,
      NEW.inventory_hash, NEW.addresses, NEW.pending_command, NEW.auto_update, NEW.disabled_at, NEW.name,
      NEW.kind, NEW.directory_trusted, NEW.host_keys_at) THEN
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
