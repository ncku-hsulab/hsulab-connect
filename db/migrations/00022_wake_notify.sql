-- +goose Up
-- The relay feed and the bridge outbox wake their readers on NOTIFY instead of polling every second
-- (store.WakeChannel). The payload names what got rows, never their content, and is delivered at commit (none on
-- rollback); duplicates within one transaction are folded into one.
-- +goose StatementBegin
CREATE FUNCTION connect_wake_feed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('connect_wake', 'feed');
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_wake_feed AFTER INSERT ON feed_items
    FOR EACH STATEMENT EXECUTE FUNCTION connect_wake_feed();

-- One notification per outbox channel that got rows (notify, machine_event).
-- +goose StatementBegin
CREATE FUNCTION connect_wake_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  queued text;
BEGIN
  FOR queued IN SELECT DISTINCT channel FROM added LOOP
    PERFORM pg_notify('connect_wake', 'outbox:' || queued);
  END LOOP;
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_wake_outbox AFTER INSERT ON bridge_outbox
    REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION connect_wake_outbox();

-- +goose Down
DROP TRIGGER IF EXISTS connect_wake_outbox ON bridge_outbox;
DROP FUNCTION IF EXISTS connect_wake_outbox();
DROP TRIGGER IF EXISTS connect_wake_feed ON feed_items;
DROP FUNCTION IF EXISTS connect_wake_feed();
