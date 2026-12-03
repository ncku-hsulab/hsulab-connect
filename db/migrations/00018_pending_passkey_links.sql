-- +goose Up
-- A pending device link may add a passkey as well as a CLI key (signing UX, 2026-12-03). A chain started by the CLI
-- gains a passkey this way: the dashboard asks for a code for the passkey and `hsulab device approve <code>` signs the
-- link with the CLI key. A PASSKEY request carries the COSE_Key and the credential ID and has no Noise key.
ALTER TABLE device_link_requests ADD COLUMN kind text NOT NULL DEFAULT 'CLI' CHECK (kind IN ('CLI', 'PASSKEY'));
ALTER TABLE device_link_requests ADD COLUMN credential_id bytea;
ALTER TABLE device_link_requests DROP CONSTRAINT device_link_requests_public_key_check;
ALTER TABLE device_link_requests DROP CONSTRAINT device_link_requests_noise_key_check;
ALTER TABLE device_link_requests ALTER COLUMN noise_key DROP NOT NULL;
ALTER TABLE device_link_requests ADD CONSTRAINT device_link_requests_kind_keys CHECK (
    (kind = 'CLI' AND octet_length(public_key) = 32 AND octet_length(noise_key) = 32 AND credential_id IS NULL)
    OR (kind = 'PASSKEY' AND octet_length(public_key) BETWEEN 1 AND 1024 AND noise_key IS NULL
        AND octet_length(credential_id) BETWEEN 1 AND 1024)
);

-- +goose Down
DELETE FROM device_link_requests WHERE kind = 'PASSKEY';
ALTER TABLE device_link_requests DROP CONSTRAINT device_link_requests_kind_keys;
ALTER TABLE device_link_requests ALTER COLUMN noise_key SET NOT NULL;
ALTER TABLE device_link_requests ADD CONSTRAINT device_link_requests_noise_key_check CHECK (octet_length(noise_key) = 32);
ALTER TABLE device_link_requests ADD CONSTRAINT device_link_requests_public_key_check CHECK (octet_length(public_key) = 32);
ALTER TABLE device_link_requests DROP COLUMN credential_id;
ALTER TABLE device_link_requests DROP COLUMN kind;
