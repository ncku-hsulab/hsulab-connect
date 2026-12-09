-- +goose Up
-- Signed administrator roster (hsulab.admin-roster/1, PROTOCOL.md 3.5.6). Each row is one accepted version: the canonical
-- envelope JSON exactly as Portal and the machines receive it, its payload hash (the next version's prevHash), the
-- administrator who submitted it and when it was issued. Connect verifies and stores versions and never signs them.
-- The table is append-only: a version is never changed or removed (the trigger below refuses it).
CREATE TABLE admin_roster_versions (
    version           bigint PRIMARY KEY CHECK (version >= 1),
    hash              text NOT NULL UNIQUE CHECK (char_length(hash) BETWEEN 1 AND 200),
    envelope          bytea NOT NULL,
    issued_at         timestamptz NOT NULL,
    signer_user_id    uuid NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);

-- +goose StatementBegin
CREATE FUNCTION admin_roster_versions_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'admin_roster_versions is append-only';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER admin_roster_versions_no_change BEFORE UPDATE OR DELETE ON admin_roster_versions
    FOR EACH ROW EXECUTE FUNCTION admin_roster_versions_append_only();

-- A stored version wakes the roster sender (internal/adminroster), so Portal hears about it at once.
-- +goose StatementBegin
CREATE FUNCTION connect_wake_admin_roster() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('connect_wake', 'admin_roster');
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_wake_admin_roster AFTER INSERT ON admin_roster_versions
    FOR EACH STATEMENT EXECUTE FUNCTION connect_wake_admin_roster();

-- +goose Down
DROP TRIGGER IF EXISTS connect_wake_admin_roster ON admin_roster_versions;
DROP FUNCTION IF EXISTS connect_wake_admin_roster();
DROP TRIGGER IF EXISTS admin_roster_versions_no_change ON admin_roster_versions;
DROP FUNCTION IF EXISTS admin_roster_versions_append_only();
DROP TABLE IF EXISTS admin_roster_versions;
