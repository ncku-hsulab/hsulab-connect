-- +goose Up
-- The WebSocket tunnel through TLS-inspecting proxies (PROTOCOL.md 8.1a) is its own transport.
ALTER TABLE machines DROP CONSTRAINT machines_transport_check;
ALTER TABLE machines ADD CONSTRAINT machines_transport_check CHECK (transport IN ('quic', 'tcp', 'ws', 'ws-tunnel'));

-- +goose Down
UPDATE machines SET transport = 'ws' WHERE transport = 'ws-tunnel';
ALTER TABLE machines DROP CONSTRAINT machines_transport_check;
ALTER TABLE machines ADD CONSTRAINT machines_transport_check CHECK (transport IN ('quic', 'tcp', 'ws'));
