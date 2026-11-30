-- +goose Up
-- Pending device-link requests (PROTOCOL.md 12.1, PK-1 follow-ups). A CLI asks for a code, shows its words,
-- and a signed-in person links the key from the dashboard or from another signing device. A code is single-use
-- and lives 10 minutes.
CREATE TABLE device_link_requests (
    code          text PRIMARY KEY CHECK (code ~ '^[A-HJ-NP-Z2-9]{8}$'),
    user_id       uuid NOT NULL,
    public_key    bytea NOT NULL CHECK (octet_length(public_key) = 32),
    noise_key     bytea NOT NULL CHECK (octet_length(noise_key) = 32),
    label         text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    linked_at     timestamptz,
    linked_key_id uuid REFERENCES user_device_keys (id) ON DELETE SET NULL,
    CHECK ((linked_at IS NULL) = (linked_key_id IS NULL))
);
CREATE INDEX device_link_requests_user_idx ON device_link_requests (user_id);

-- +goose Down
DROP TABLE IF EXISTS device_link_requests;
