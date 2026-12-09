-- +goose Up
-- The administrator roster reaches hsulabd over the relay feed (PROTOCOL.md 3.5.6): one item per stored version, carrying
-- the full chain ascending. Relays skip unknown kinds, so the item is safe before a relay understands it.
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key', 'admin_roster'));

-- +goose Down
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));
