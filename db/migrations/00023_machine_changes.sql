-- +goose Up
-- Machine changes for open dashboards (P8, PROTOCOL.md 6.2). Triggers note which parts of a machine changed;
-- the sender (internal/machinechanges) delivers them to Portal, which tells the people who may see the machine.
-- One row per machine: changes merge until the row is sent, so a burst becomes one event. The rows are hints for
-- pages that refetch through the API, so the table is UNLOGGED (no WAL): a crash empties it, and pages catch up on
-- their next focus or stream reconnect.
CREATE SEQUENCE machine_changes_rev;
CREATE UNLOGGED TABLE machine_changes (
    -- No foreign key: a removed machine's change outlives the machine.
    machine_id  uuid PRIMARY KEY,
    -- state, policy, services, access, requests, accounts, removed.
    kinds       text[] NOT NULL,
    -- People and roles who must hear besides the machine's current audience: a grantee whose grant ended, the
    -- requester of an access request, the owner of a removed machine.
    user_ids    uuid[] NOT NULL DEFAULT '{}',
    role_ids    uuid[] NOT NULL DEFAULT '{}',
    -- Bumped on every merge, so the sender deletes only what it sent.
    rev         bigint NOT NULL DEFAULT nextval('machine_changes_rev'),
    changed_at  timestamptz NOT NULL DEFAULT now()
);

-- +goose StatementBegin
CREATE FUNCTION connect_note_machine_change(machine uuid, kind text, users uuid[], roles uuid[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO machine_changes (machine_id, kinds, user_ids, role_ids)
  VALUES (machine, ARRAY[kind], COALESCE(users, '{}'), COALESCE(roles, '{}'))
  ON CONFLICT (machine_id) DO UPDATE SET
    kinds = ARRAY(SELECT DISTINCT unnest(machine_changes.kinds || EXCLUDED.kinds) ORDER BY 1),
    user_ids = ARRAY(SELECT DISTINCT unnest(machine_changes.user_ids || EXCLUDED.user_ids)),
    role_ids = ARRAY(SELECT DISTINCT unnest(machine_changes.role_ids || EXCLUDED.role_ids)),
    rev = nextval('machine_changes_rev');
  -- Folded into one notification per transaction; delivered at commit, none on rollback.
  PERFORM pg_notify('connect_wake', 'machine_change');
END;
$$;
-- +goose StatementEnd

-- Machines: only columns a page shows. The writes already skip unchanged values, so this fires on real changes.
-- +goose StatementBegin
CREATE FUNCTION connect_machine_changed() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER connect_machine_changed AFTER UPDATE OR DELETE ON machines
    FOR EACH ROW EXECUTE FUNCTION connect_machine_changed();

-- Grants: the grantee hears too, also when the grant ended (revoked, or removed with its machine). Retention
-- deletes grants that had already ended; those change nothing a page shows and are not noted.
-- +goose StatementBegin
CREATE FUNCTION connect_grant_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  g machine_grants;
BEGIN
  IF TG_OP = 'DELETE' THEN
    g := OLD;
    IF g.revoked_at IS NOT NULL OR g.expires_at <= now() THEN
      RETURN NULL;
    END IF;
  ELSE
    g := NEW;
  END IF;
  PERFORM connect_note_machine_change(g.machine_id, 'access',
    ARRAY_REMOVE(ARRAY[g.grantee_user_id], NULL), ARRAY_REMOVE(ARRAY[g.grantee_role_id], NULL));
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_grant_changed AFTER INSERT OR UPDATE OR DELETE ON machine_grants
    FOR EACH ROW EXECUTE FUNCTION connect_grant_changed();

-- Access requests: the requester hears too (their own request moved). Retention deletes old, decided requests
-- that no page waits on, so deletes are not noted.
-- +goose StatementBegin
CREATE FUNCTION connect_request_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM connect_note_machine_change(NEW.machine_id, 'requests', ARRAY[NEW.requester_user_id], NULL);
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_request_changed AFTER INSERT OR UPDATE ON machine_access_requests
    FOR EACH ROW EXECUTE FUNCTION connect_request_changed();

-- Tables whose rows only change one kind for the machine's own audience.
-- +goose StatementBegin
CREATE FUNCTION connect_machine_part_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM connect_note_machine_change(OLD.machine_id, TG_ARGV[0], NULL, NULL);
  ELSE
    PERFORM connect_note_machine_change(NEW.machine_id, TG_ARGV[0], NULL, NULL);
  END IF;
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_services_changed AFTER INSERT OR UPDATE OR DELETE ON machine_services
    FOR EACH ROW EXECUTE FUNCTION connect_machine_part_changed('services');
CREATE TRIGGER connect_reductions_changed AFTER INSERT OR UPDATE OR DELETE ON machine_reductions
    FOR EACH ROW EXECUTE FUNCTION connect_machine_part_changed('access');
CREATE TRIGGER connect_local_accounts_changed AFTER INSERT OR UPDATE OR DELETE ON machine_local_accounts
    FOR EACH ROW EXECUTE FUNCTION connect_machine_part_changed('accounts');
CREATE TRIGGER connect_account_confirmations_changed AFTER INSERT OR UPDATE ON machine_account_confirmations
    FOR EACH ROW EXECUTE FUNCTION connect_machine_part_changed('accounts');

-- +goose Down
DROP TRIGGER IF EXISTS connect_account_confirmations_changed ON machine_account_confirmations;
DROP TRIGGER IF EXISTS connect_local_accounts_changed ON machine_local_accounts;
DROP TRIGGER IF EXISTS connect_reductions_changed ON machine_reductions;
DROP TRIGGER IF EXISTS connect_services_changed ON machine_services;
DROP FUNCTION IF EXISTS connect_machine_part_changed();
DROP TRIGGER IF EXISTS connect_request_changed ON machine_access_requests;
DROP FUNCTION IF EXISTS connect_request_changed();
DROP TRIGGER IF EXISTS connect_grant_changed ON machine_grants;
DROP FUNCTION IF EXISTS connect_grant_changed();
DROP TRIGGER IF EXISTS connect_machine_changed ON machines;
DROP FUNCTION IF EXISTS connect_machine_changed();
DROP FUNCTION IF EXISTS connect_note_machine_change(uuid, text, uuid[], uuid[]);
DROP TABLE IF EXISTS machine_changes;
DROP SEQUENCE IF EXISTS machine_changes_rev;
