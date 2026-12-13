-- +goose Up
CREATE TABLE mesh_policies (
    machine_id uuid NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    version bigint NOT NULL CHECK (version > 0),
    head_hash text NOT NULL,
    envelope bytea NOT NULL,
    uploaded_by_user_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(machine_id,version)
);
CREATE TRIGGER mesh_policy_change AFTER INSERT OR DELETE ON mesh_policies
FOR EACH STATEMENT EXECUTE FUNCTION connect_note_access_view();

-- Discovery index only. Keep retired IDs at their last version so a later
-- policy cannot resurrect them. Only a row matching the current head is live.
CREATE TABLE mesh_grants (
    machine_id uuid NOT NULL,
    version bigint NOT NULL,
    grant_id uuid NOT NULL,
    grantee_user_id uuid,
    grantee_role_id uuid,
    PRIMARY KEY (machine_id, grant_id),
    FOREIGN KEY (machine_id, version) REFERENCES mesh_policies(machine_id, version) ON DELETE CASCADE,
    CHECK ((grantee_user_id IS NULL) <> (grantee_role_id IS NULL))
);
CREATE INDEX mesh_grants_user_idx ON mesh_grants(grantee_user_id) WHERE grantee_user_id IS NOT NULL;
CREATE INDEX mesh_grants_role_idx ON mesh_grants(grantee_role_id) WHERE grantee_role_id IS NOT NULL;

-- Keep the old owner's history private, including after a transfer back.
-- A new authority must establish its own trust chain before rejoining.
CREATE TABLE mesh_scope_changes (
    machine_id uuid PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE
);
-- +goose StatementBegin
CREATE FUNCTION mesh_scope_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM machine_policy_versions WHERE machine_id=NEW.id AND version=1) THEN
        INSERT INTO mesh_scope_changes(machine_id) VALUES (NEW.id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER mesh_scope_change AFTER UPDATE OF owner_user_id, kind, public_key ON machines
FOR EACH ROW WHEN (OLD.owner_user_id IS DISTINCT FROM NEW.owner_user_id
 OR OLD.kind IS DISTINCT FROM NEW.kind OR OLD.public_key IS DISTINCT FROM NEW.public_key)
EXECUTE FUNCTION mesh_scope_changed();

-- +goose Down
DROP TRIGGER mesh_scope_change ON machines;
DROP FUNCTION mesh_scope_changed();
DROP TABLE mesh_scope_changes;
DROP TABLE mesh_grants;
DROP TABLE mesh_policies;
