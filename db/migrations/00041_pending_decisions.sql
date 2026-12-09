-- +goose Up
-- One pending-decision model (PROTOCOL.md 12.16). Access requests, signing requests, device-link requests and account
-- confirmations share one lifecycle: created PENDING, then decided once (APPROVED or DENIED), cancelled by the requester,
-- or EXPIRED by the expiry job. They are one table and one state machine (internal/pending). What each kind asks for is
-- its body, what its decision produced is its outcome; each kind keeps its own authorization check and verifier.
-- The existing rows are moved in (owner approved, 2026-12-09).
CREATE TABLE pending_decisions (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text NOT NULL CHECK (kind IN ('access_request', 'signing_request', 'device_link', 'account_confirmation')),
    -- The person who asked (access, signing, device link) or who must confirm (account confirmation).
    user_id       uuid NOT NULL,
    machine_id    uuid REFERENCES machines (id) ON DELETE CASCADE,
    -- The code a device-link request is found by.
    code          text UNIQUE CHECK (code ~ '^[A-HJ-NP-Z2-9]{8}$'),
    status        text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED')),
    body          jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object' AND octet_length(body::text) <= 131072),
    outcome       jsonb CHECK (outcome IS NULL OR jsonb_typeof(outcome) = 'object'),
    decided_by_id uuid,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    decided_at    timestamptz,
    -- A denial its decider can take back until undo_until (access requests). final_at records that the window ended
    -- without an undo.
    undo_until    timestamptz,
    undone_at     timestamptz,
    undone_by_id  uuid,
    final_at      timestamptz,
    CHECK ((status = 'PENDING') = (decided_at IS NULL)),
    CHECK ((kind = 'device_link') = (code IS NOT NULL)),
    CHECK (kind NOT IN ('access_request', 'account_confirmation') OR machine_id IS NOT NULL)
);
CREATE INDEX pending_decisions_user_idx ON pending_decisions (kind, user_id, created_at DESC);
CREATE INDEX pending_decisions_machine_idx ON pending_decisions (machine_id, created_at DESC) WHERE machine_id IS NOT NULL;
CREATE INDEX pending_decisions_open_idx ON pending_decisions (expires_at) WHERE status = 'PENDING';
CREATE INDEX pending_decisions_denied_open_idx ON pending_decisions (undo_until)
    WHERE status = 'DENIED' AND final_at IS NULL AND undone_at IS NULL AND undo_until IS NOT NULL;

INSERT INTO pending_decisions (id, kind, user_id, machine_id, status, body, outcome, decided_by_id, created_at, expires_at,
                               decided_at, undo_until, undone_at, undone_by_id, final_at)
SELECT id, 'access_request', requester_user_id, machine_id, status,
       jsonb_build_object('deviceKeyId', device_key_id, 'permissions', to_jsonb(permissions),
                          'sshAccounts', to_jsonb(ssh_accounts), 'durationSec', duration_sec, 'reason', reason),
       CASE WHEN grant_id IS NULL THEN NULL ELSE jsonb_build_object('grantId', grant_id) END,
       decided_by_id, created_at, expires_at, decided_at, undo_until, undone_at, undone_by_id, decision_final_at
FROM machine_access_requests;

INSERT INTO pending_decisions (id, kind, user_id, machine_id, status, body, outcome, created_at, expires_at, decided_at)
SELECT id, 'signing_request', user_id, machine_id, CASE status WHEN 'SIGNED' THEN 'APPROVED' ELSE status END,
       jsonb_build_object('requesterSid', requester_sid, 'deviceLabel', device_label,
                          'payload', replace(encode(payload, 'base64'), E'\n', ''), 'documentKind', document_kind),
       CASE WHEN signature IS NULL THEN NULL
            ELSE jsonb_strip_nulls(jsonb_build_object('signature', signature, 'chains', chains)) END,
       created_at, expires_at, decided_at
FROM signing_requests;

INSERT INTO pending_decisions (kind, user_id, code, status, body, outcome, created_at, expires_at, decided_at)
SELECT 'device_link', user_id, code,
       CASE WHEN linked_at IS NOT NULL THEN 'APPROVED' WHEN expires_at <= now() THEN 'EXPIRED' ELSE 'PENDING' END,
       jsonb_strip_nulls(jsonb_build_object(
           'linkKind', kind, 'label', label,
           'publicKey', replace(encode(public_key, 'base64'), E'\n', ''),
           'noiseKey', replace(encode(noise_key, 'base64'), E'\n', ''),
           'credentialId', replace(encode(credential_id, 'base64'), E'\n', ''))),
       CASE WHEN linked_key_id IS NULL THEN NULL ELSE jsonb_build_object('linkedKeyId', linked_key_id) END,
       created_at, expires_at,
       CASE WHEN linked_at IS NOT NULL THEN linked_at WHEN expires_at <= now() THEN expires_at END
FROM device_link_requests;

INSERT INTO pending_decisions (id, kind, user_id, machine_id, status, body, outcome, decided_by_id, created_at, expires_at,
                               decided_at)
SELECT id, 'account_confirmation', user_id, machine_id,
       CASE WHEN status <> 'pending' THEN 'APPROVED' WHEN expires_at <= now() THEN 'EXPIRED' ELSE 'PENDING' END,
       jsonb_build_object('grantId', grant_id, 'account', account),
       CASE WHEN status IN ('created', 'failed')
            THEN jsonb_strip_nulls(jsonb_build_object('result', status, 'code', result_code, 'at', result_at)) END,
       CASE WHEN status <> 'pending' THEN user_id END, created_at, expires_at,
       CASE WHEN status <> 'pending' THEN created_at WHEN expires_at <= now() THEN expires_at END
FROM machine_account_confirmations;

ALTER TABLE action_tokens DROP CONSTRAINT action_tokens_request_id_fkey;
ALTER TABLE action_tokens ADD CONSTRAINT action_tokens_request_id_fkey
    FOREIGN KEY (request_id) REFERENCES pending_decisions (id) ON DELETE CASCADE;
ALTER TABLE machine_grants DROP CONSTRAINT machine_grants_request_fk;
ALTER TABLE machine_grants ADD CONSTRAINT machine_grants_request_fk
    FOREIGN KEY (request_id) REFERENCES pending_decisions (id) ON DELETE SET NULL;

-- Open dashboards hear of their machine's access requests (the requester too) and account confirmations, as before.
-- +goose StatementBegin
CREATE FUNCTION connect_pending_decision_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.kind = 'access_request' THEN
    PERFORM connect_note_machine_change(NEW.machine_id, 'requests', ARRAY[NEW.user_id], NULL);
  ELSIF NEW.kind = 'account_confirmation' THEN
    PERFORM connect_note_machine_change(NEW.machine_id, 'accounts', NULL, NULL);
  END IF;
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_pending_decision_changed AFTER INSERT OR UPDATE ON pending_decisions
    FOR EACH ROW WHEN (NEW.kind IN ('access_request', 'account_confirmation'))
    EXECUTE FUNCTION connect_pending_decision_changed();

DROP TABLE machine_access_requests;
DROP FUNCTION connect_request_changed();
DROP TABLE signing_requests;
DROP TABLE device_link_requests;
DROP TABLE machine_account_confirmations;

-- +goose Down
-- The four tables come back empty: the rows are not moved back.
DROP TRIGGER IF EXISTS connect_pending_decision_changed ON pending_decisions;
DROP FUNCTION IF EXISTS connect_pending_decision_changed();

CREATE TABLE machine_access_requests (
    id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id               uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    requester_user_id        uuid NOT NULL,
    device_key_id            uuid NOT NULL REFERENCES user_device_keys (id) ON DELETE RESTRICT,
    permissions              text[] NOT NULL CHECK (cardinality(permissions) > 0 AND permissions <@ ARRAY['VIEW', 'FORWARD', 'SSH']::text[]),
    ssh_accounts             text[] NOT NULL DEFAULT '{}',
    duration_sec             integer CHECK (duration_sec IS NULL OR duration_sec > 0),
    reason                   text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 280),
    status                   text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED')),
    expires_at               timestamptz NOT NULL,
    decided_by_id            uuid,
    decided_at               timestamptz,
    grant_id                 uuid REFERENCES machine_grants (id) ON DELETE SET NULL,
    created_at               timestamptz NOT NULL DEFAULT now(),
    undo_until               timestamptz,
    undo_previous_status     text CHECK (undo_previous_status = 'PENDING'),
    undo_previous_expires_at timestamptz,
    undone_at                timestamptz,
    undone_by_id             uuid,
    decision_final_at        timestamptz,
    CHECK ((status = 'PENDING') = (decided_at IS NULL)),
    CHECK (status <> 'APPROVED' OR grant_id IS NOT NULL)
);
CREATE INDEX machine_access_requests_pending_idx ON machine_access_requests (expires_at) WHERE status = 'PENDING';
CREATE INDEX machine_access_requests_machine_idx ON machine_access_requests (machine_id, created_at DESC);
CREATE INDEX machine_access_requests_requester_idx ON machine_access_requests (requester_user_id, created_at DESC);
CREATE INDEX machine_access_requests_denied_final_idx ON machine_access_requests (undo_until)
    WHERE status = 'DENIED' AND decision_final_at IS NULL;
-- +goose StatementBegin
CREATE FUNCTION connect_request_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM connect_note_machine_change(NEW.machine_id, 'requests', ARRAY[NEW.requester_user_id], NULL);
  RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER connect_request_changed AFTER INSERT OR UPDATE ON machine_access_requests
    FOR EACH ROW EXECUTE FUNCTION connect_request_changed();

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

CREATE TABLE device_link_requests (
    code          text PRIMARY KEY CHECK (code ~ '^[A-HJ-NP-Z2-9]{8}$'),
    user_id       uuid NOT NULL,
    public_key    bytea NOT NULL,
    noise_key     bytea,
    label         text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    linked_at     timestamptz,
    linked_key_id uuid REFERENCES user_device_keys (id) ON DELETE SET NULL,
    kind          text NOT NULL DEFAULT 'CLI' CHECK (kind IN ('CLI', 'PASSKEY')),
    credential_id bytea,
    CHECK ((linked_at IS NULL) = (linked_key_id IS NULL)),
    CONSTRAINT device_link_requests_kind_keys CHECK (
        (kind = 'CLI' AND octet_length(public_key) = 32 AND octet_length(noise_key) = 32 AND credential_id IS NULL)
        OR (kind = 'PASSKEY' AND octet_length(public_key) BETWEEN 1 AND 1024 AND noise_key IS NULL
            AND octet_length(credential_id) BETWEEN 1 AND 1024)
    )
);
CREATE INDEX device_link_requests_user_idx ON device_link_requests (user_id);

CREATE TABLE machine_account_confirmations (
    id          uuid PRIMARY KEY,
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL,
    grant_id    text NOT NULL CHECK (char_length(grant_id) <= 64),
    account     text NOT NULL CHECK (account ~ '^[a-z_][a-z0-9_-]{0,31}$'),
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'created', 'failed')),
    result_code text,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    result_at   timestamptz
);
CREATE INDEX machine_account_confirmations_machine_idx ON machine_account_confirmations (machine_id, created_at DESC);
CREATE TRIGGER connect_account_confirmations_changed AFTER INSERT OR UPDATE ON machine_account_confirmations
    FOR EACH ROW EXECUTE FUNCTION connect_machine_part_changed('accounts');

DELETE FROM action_tokens;
ALTER TABLE action_tokens DROP CONSTRAINT action_tokens_request_id_fkey;
ALTER TABLE action_tokens ADD CONSTRAINT action_tokens_request_id_fkey
    FOREIGN KEY (request_id) REFERENCES machine_access_requests (id) ON DELETE CASCADE;
UPDATE machine_grants SET request_id = NULL WHERE request_id IS NOT NULL;
ALTER TABLE machine_grants DROP CONSTRAINT machine_grants_request_fk;
ALTER TABLE machine_grants ADD CONSTRAINT machine_grants_request_fk
    FOREIGN KEY (request_id) REFERENCES machine_access_requests (id) ON DELETE SET NULL;

DROP TABLE IF EXISTS pending_decisions;
