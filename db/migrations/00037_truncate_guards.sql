-- +goose Up
-- TRUNCATE skips row-level UPDATE and DELETE triggers, so the append-only guard of admin_roster_versions (00029) must
-- refuse TRUNCATE too. TRUNCATE supports statement-level triggers only.
-- +goose StatementBegin
CREATE FUNCTION admin_roster_versions_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'admin_roster_versions is append-only';
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER admin_roster_versions_no_truncate BEFORE TRUNCATE ON admin_roster_versions
    FOR EACH STATEMENT EXECUTE FUNCTION admin_roster_versions_no_truncate();

-- +goose Down
DROP TRIGGER IF EXISTS admin_roster_versions_no_truncate ON admin_roster_versions;
DROP FUNCTION IF EXISTS admin_roster_versions_no_truncate();
