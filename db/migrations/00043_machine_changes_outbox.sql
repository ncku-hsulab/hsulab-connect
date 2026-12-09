-- +goose Up
-- Machine changes for open dashboards (P8) are one bridge_outbox channel, 'machine_change' (PROTOCOL.md 12.19). The
-- UNLOGGED machine_changes table, its rev sequence and the separate wake topic are gone. One pending row per machine,
-- id 'machine_change:<machine id>', merges the kinds and the people and roles noted until the sender delivers it and
-- deletes it. A row is due 300 ms after its first change, so a burst leaves as one request.
ALTER TABLE bridge_outbox DROP CONSTRAINT bridge_outbox_channel_check;
ALTER TABLE bridge_outbox ADD CONSTRAINT bridge_outbox_channel_check CHECK (channel IN ('notify', 'machine_event', 'machine_change'));

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION connect_note_machine_change(machine uuid, kind text, users uuid[], roles uuid[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO bridge_outbox (id, channel, machine_id, payload, next_attempt_at)
  VALUES ('machine_change:' || machine::text, 'machine_change', machine,
          jsonb_build_object('noted', clock_timestamp(), 'kinds', jsonb_build_array(kind),
                             'userIds', to_jsonb(COALESCE(users, '{}'::uuid[])),
                             'roleIds', to_jsonb(COALESCE(roles, '{}'::uuid[]))),
          now() + interval '300 milliseconds')
  ON CONFLICT (id) DO UPDATE SET payload = jsonb_build_object(
    -- Every merge moves 'noted', so the sender's delete-if-unchanged keeps a change that landed during its request.
    'noted', clock_timestamp(),
    'kinds', (SELECT jsonb_agg(DISTINCT t.v ORDER BY t.v)
              FROM jsonb_array_elements_text((bridge_outbox.payload->'kinds') || (EXCLUDED.payload->'kinds')) AS t(v)),
    'userIds', (SELECT COALESCE(jsonb_agg(DISTINCT t.v ORDER BY t.v), '[]'::jsonb)
                FROM jsonb_array_elements_text((bridge_outbox.payload->'userIds') || (EXCLUDED.payload->'userIds')) AS t(v)),
    'roleIds', (SELECT COALESCE(jsonb_agg(DISTINCT t.v ORDER BY t.v), '[]'::jsonb)
                FROM jsonb_array_elements_text((bridge_outbox.payload->'roleIds') || (EXCLUDED.payload->'roleIds')) AS t(v)));
END;
$$;
-- +goose StatementEnd

-- An access change of a machine (a reduction, a revoked or expired grant) changes who can do what on it. This replaces
-- the trigger on machine_reductions that migration 00040 dropped with the table.
-- +goose StatementBegin
CREATE FUNCTION connect_access_change_noted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM connect_note_machine_change(NEW.machine_id, 'access', NULL, NULL);
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_access_change_noted AFTER INSERT OR UPDATE ON access_changes
    FOR EACH ROW WHEN (NEW.machine_id IS NOT NULL) EXECUTE FUNCTION connect_access_change_noted();

DROP TABLE machine_changes;
DROP SEQUENCE machine_changes_rev;

-- +goose Down
DROP TRIGGER IF EXISTS connect_access_change_noted ON access_changes;
DROP FUNCTION IF EXISTS connect_access_change_noted();
DELETE FROM bridge_outbox WHERE channel = 'machine_change';
ALTER TABLE bridge_outbox DROP CONSTRAINT bridge_outbox_channel_check;
ALTER TABLE bridge_outbox ADD CONSTRAINT bridge_outbox_channel_check CHECK (channel IN ('notify', 'machine_event'));
CREATE SEQUENCE machine_changes_rev;
CREATE UNLOGGED TABLE machine_changes (
    machine_id  uuid PRIMARY KEY,
    kinds       text[] NOT NULL,
    user_ids    uuid[] NOT NULL DEFAULT '{}',
    role_ids    uuid[] NOT NULL DEFAULT '{}',
    rev         bigint NOT NULL DEFAULT nextval('machine_changes_rev'),
    changed_at  timestamptz NOT NULL DEFAULT now()
);
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION connect_note_machine_change(machine uuid, kind text, users uuid[], roles uuid[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO machine_changes (machine_id, kinds, user_ids, role_ids)
  VALUES (machine, ARRAY[kind], COALESCE(users, '{}'), COALESCE(roles, '{}'))
  ON CONFLICT (machine_id) DO UPDATE SET
    kinds = ARRAY(SELECT DISTINCT unnest(machine_changes.kinds || EXCLUDED.kinds) ORDER BY 1),
    user_ids = ARRAY(SELECT DISTINCT unnest(machine_changes.user_ids || EXCLUDED.user_ids)),
    role_ids = ARRAY(SELECT DISTINCT unnest(machine_changes.role_ids || EXCLUDED.role_ids)),
    rev = nextval('machine_changes_rev');
  PERFORM pg_notify('connect_wake', 'machine_change');
END;
$$;
-- +goose StatementEnd
