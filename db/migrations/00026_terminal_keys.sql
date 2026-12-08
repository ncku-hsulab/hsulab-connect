-- +goose Up
-- Web terminal keys (PROTOCOL.md 12.8). A browser tab makes an Ed25519 key and an X25519 Noise key it cannot export,
-- and a Passkey (or a session key within the 10-minute window) signs a hsulab.terminal-key/1 document for one
-- machine. Connect keeps it to bind it to the sign-in (sid), to feed it to the relay, and to revoke it on sign-out,
-- on removal of its signer, when the user is disabled, and when the tab closes. document is the canonical envelope.
CREATE TABLE terminal_keys (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL,
    machine_id     uuid NOT NULL,
    key_id         text NOT NULL UNIQUE CHECK (key_id ~ '^sha256:[0-9a-f]{64}$'),
    public_key     bytea NOT NULL CHECK (octet_length(public_key) = 32),
    noise_key      bytea NOT NULL CHECK (octet_length(noise_key) = 32),
    label          text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    sid            text NOT NULL CHECK (char_length(sid) BETWEEN 1 AND 200),
    -- The chain Passkey or session key that signed the document.
    signer_key_id  text NOT NULL CHECK (signer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    document       bytea NOT NULL,
    issued_at      timestamptz NOT NULL,
    open_until     timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at     timestamptz,
    revoke_reason  text CHECK (revoke_reason IN ('closed', 'signed_out', 'signer_revoked', 'user_disabled')),
    CHECK (open_until > issued_at AND open_until <= expires_at),
    CHECK (expires_at > issued_at AND expires_at - issued_at <= interval '8 hours'),
    CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX terminal_keys_user_idx ON terminal_keys (user_id, created_at DESC);
CREATE INDEX terminal_keys_sid_idx ON terminal_keys (sid) WHERE revoked_at IS NULL;
CREATE INDEX terminal_keys_signer_idx ON terminal_keys (user_id, signer_key_id) WHERE revoked_at IS NULL;
CREATE INDEX terminal_keys_expires_idx ON terminal_keys (expires_at);

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin', 'terminal_key'));

-- +goose Down
DELETE FROM feed_items WHERE kind = 'terminal_key';
ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction', 'machine_settings', 'account_removal', 'account_confirm', 'portal_key_pin'));
DROP TABLE IF EXISTS terminal_keys;
