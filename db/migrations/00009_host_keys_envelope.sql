-- +goose Up
-- I5 follow-ups (PROTOCOL.md 12.1): the machine-signed host-keys envelope is stored as received, next to the
-- verified payload, so clients verify the signature themselves and never trust the payload alone.
ALTER TABLE machines ADD COLUMN host_keys_envelope jsonb CHECK (host_keys_envelope IS NULL OR jsonb_typeof(host_keys_envelope) = 'object');

-- +goose Down
ALTER TABLE machines DROP COLUMN IF EXISTS host_keys_envelope;
