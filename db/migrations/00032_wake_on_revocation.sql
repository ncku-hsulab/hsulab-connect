-- +goose Up
-- A device-key revocation wakes the Portal roster sender (topic admin_roster, the same wake as a stored roster version), so
-- Portal learns the revocation's roster position at once instead of at the next ten-minute resync. Carried-over rows
-- are not revocations (CarryDeviceKey), so they do not wake it.
CREATE TRIGGER connect_wake_device_revocation AFTER UPDATE ON user_device_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NOT NEW.carried_over)
    EXECUTE FUNCTION connect_wake_admin_roster();

-- +goose Down
DROP TRIGGER IF EXISTS connect_wake_device_revocation ON user_device_keys;
