-- +goose Up
-- Login-bound browser signing (PROTOCOL.md 12.3). A session key is a P-256 key a browser made at sign-in, delegated
-- by a Passkey of the person's chain with a hsulab.session-key/1 document. It is not a chain member. Connect keeps it
-- to check that an upload signed by it comes from the same sign-in (sid), to list it under 簽名裝置, and to revoke it
-- on sign-out, on removal of its Passkey and on request. delegation is the canonical envelope the Passkey signed.
CREATE TABLE session_keys (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL,
    key_id         text NOT NULL CHECK (key_id ~ '^sha256:[0-9a-f]{64}$'),
    public_key     bytea NOT NULL CHECK (octet_length(public_key) = 65),
    label          text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    sid            text NOT NULL CHECK (char_length(sid) BETWEEN 1 AND 200),
    passkey_key_id text NOT NULL CHECK (passkey_key_id ~ '^sha256:[0-9a-f]{64}$'),
    delegation     bytea NOT NULL,
    issued_at      timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz,
    revoked_at     timestamptz,
    revoke_reason  text CHECK (revoke_reason IN ('user', 'signed_out', 'passkey_removed')),
    CHECK (expires_at > issued_at),
    CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
-- One live row per key and person; a re-bind updates it in place.
CREATE UNIQUE INDEX session_keys_live_key_idx ON session_keys (user_id, key_id) WHERE revoked_at IS NULL;
CREATE INDEX session_keys_sid_idx ON session_keys (sid) WHERE revoked_at IS NULL;
CREATE INDEX session_keys_passkey_idx ON session_keys (user_id, passkey_key_id) WHERE revoked_at IS NULL;

-- Approval on another device (PROTOCOL.md 12.3.6). A browser that cannot sign asks the person's other devices to
-- sign a canonical payload for it. Connect stores the payload and, once another session of the same person signs,
-- the signature and that signer's chain proofs. Connect never signs. A request lives 5 minutes.
CREATE TABLE signing_requests (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL,
    requester_sid text NOT NULL CHECK (char_length(requester_sid) BETWEEN 1 AND 200),
    device_label  text NOT NULL CHECK (char_length(device_label) BETWEEN 1 AND 80),
    payload       bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 65536),
    document_kind text NOT NULL CHECK (char_length(document_kind) BETWEEN 1 AND 80),
    machine_id    uuid REFERENCES machines (id) ON DELETE CASCADE,
    status        text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SIGNED', 'DENIED')),
    signature     jsonb,
    chains        jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    decided_at    timestamptz,
    CHECK ((status = 'SIGNED') = (signature IS NOT NULL)),
    CHECK ((status = 'PENDING') = (decided_at IS NULL))
);
CREATE INDEX signing_requests_user_idx ON signing_requests (user_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS signing_requests;
DROP TABLE IF EXISTS session_keys;
