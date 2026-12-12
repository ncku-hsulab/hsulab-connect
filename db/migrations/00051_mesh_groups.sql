-- +goose Up
-- Each document is the administrator's private, signed group revision.
-- Relay views use pair proofs derived from the current revision only.
CREATE TABLE mesh_groups (
    group_id uuid NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    head_hash text NOT NULL,
    document bytea NOT NULL,
    uploaded_by_user_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, version)
);
CREATE TRIGGER mesh_group_change AFTER INSERT OR DELETE ON mesh_groups
FOR EACH STATEMENT EXECUTE FUNCTION connect_note_access_view();

-- A discovery index, replaced in the same transaction as the group head.
-- Deleting a machine removes it from discovery, never from signed history.
CREATE TABLE mesh_group_members (
    group_id uuid NOT NULL,
    version bigint NOT NULL,
    machine_id uuid NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, machine_id),
    FOREIGN KEY (group_id, version) REFERENCES mesh_groups(group_id, version) ON DELETE CASCADE
);
CREATE INDEX mesh_group_members_machine_idx ON mesh_group_members(machine_id);

-- +goose Down
DROP TABLE mesh_group_members;
DROP TABLE mesh_groups;
