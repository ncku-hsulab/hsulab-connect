-- +goose Up
-- An enrollment or a chain reset inserts a device key row, which wakes the Portal roster sender (topic admin_roster), so
-- Portal receives the new current chain root at once (chainRoots). The sender sends the full set on every flush.
CREATE TRIGGER connect_wake_chain_root AFTER INSERT ON user_device_keys
    FOR EACH ROW EXECUTE FUNCTION connect_wake_admin_roster();

-- +goose Down
DROP TRIGGER IF EXISTS connect_wake_chain_root ON user_device_keys;
