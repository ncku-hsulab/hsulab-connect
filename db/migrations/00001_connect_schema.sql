-- +goose Up
-- HsuLab Connect data model (design doc section 4.1). User and role IDs are Portal IDs and are
-- deliberately not foreign keys: directory_users / directory_roles mirror Portal and deletions
-- arrive through the directory stream.

CREATE TABLE machines (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name              text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    kind              text NOT NULL CHECK (kind IN ('PERSONAL', 'LAB')),
    owner_user_id     uuid NOT NULL,
    public_key        bytea NOT NULL CHECK (octet_length(public_key) = 32),
    key_fingerprint   text NOT NULL UNIQUE CHECK (key_fingerprint ~ '^[0-9a-f]{64}$'),
    -- Latest accepted machine-policy version; 0 means no policy yet.
    policy_version    bigint NOT NULL DEFAULT 0 CHECK (policy_version >= 0),
    -- base64url SHA-256 of the accepted payload bytes of policy_version (chain head).
    policy_head_hash  text,
    -- Canonical signed envelope bytes of the latest accepted policy (stored and forwarded, never produced here).
    policy_envelope   bytea,
    hostname          text CHECK (char_length(hostname) <= 120),
    os                text CHECK (char_length(os) <= 40),
    arch              text CHECK (char_length(arch) <= 16),
    daemon_version    text CHECK (char_length(daemon_version) <= 32),
    inventory         jsonb,
    inventory_hash    text CHECK (inventory_hash ~ '^[0-9a-f]{64}$'),
    addresses         text[] NOT NULL DEFAULT '{}',
    last_online_at    timestamptz,
    online            boolean NOT NULL DEFAULT false,
    transport         text CHECK (transport IN ('quic', 'tcp', 'ws')),
    pending_command   jsonb,
    disabled_at       timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CHECK ((policy_version = 0) = (policy_envelope IS NULL)),
    CHECK (policy_head_hash IS NULL OR policy_version > 0)
);
CREATE INDEX machines_owner_idx ON machines (owner_user_id);

CREATE TABLE user_device_keys (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('CLI', 'PASSKEY', 'MACHINE')),
    -- Ed25519 raw public key (32 bytes) for CLI keys; COSE_Key bytes for passkeys.
    public_key    bytea NOT NULL CHECK (octet_length(public_key) > 0),
    credential_id bytea UNIQUE,
    label         text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    signed_by_id  uuid REFERENCES user_device_keys (id) ON DELETE RESTRICT,
    signature     bytea,
    chain_seq     integer NOT NULL CHECK (chain_seq >= 0),
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, chain_seq),
    UNIQUE (user_id, public_key),
    -- The chain root (seq 0) is self-signed at first sign-in; every later link has a signer.
    CHECK ((chain_seq = 0) = (signed_by_id IS NULL)),
    CHECK (signed_by_id IS NULL OR signature IS NOT NULL)
);
CREATE INDEX user_device_keys_user_idx ON user_device_keys (user_id) WHERE revoked_at IS NULL;

CREATE TABLE machine_services (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    name        text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    protocol    text NOT NULL CHECK (protocol IN ('TCP', 'HTTP', 'UDP')),
    port        integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    UNIQUE (machine_id, name)
);

CREATE TABLE machine_grants (
    -- Grant IDs are chosen by the signer and live inside the signed policy document.
    id              uuid PRIMARY KEY,
    machine_id      uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    grantee_user_id uuid,
    grantee_role_id uuid,
    permissions     text[] NOT NULL CHECK (cardinality(permissions) > 0 AND permissions <@ ARRAY['VIEW', 'FORWARD', 'SSH']::text[]),
    ssh_accounts    text[] NOT NULL DEFAULT '{}',
    device_key_id   uuid REFERENCES user_device_keys (id) ON DELETE RESTRICT,
    expires_at      timestamptz,
    policy_version  bigint NOT NULL CHECK (policy_version > 0),
    request_id      uuid,
    revoked_at      timestamptz,
    revoked_by_id   uuid,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((grantee_user_id IS NULL) <> (grantee_role_id IS NULL)),
    CHECK ((revoked_at IS NULL) = (revoked_by_id IS NULL))
);
CREATE INDEX machine_grants_machine_active_idx ON machine_grants (machine_id) WHERE revoked_at IS NULL;
CREATE INDEX machine_grants_grantee_user_idx ON machine_grants (grantee_user_id) WHERE grantee_user_id IS NOT NULL;
CREATE INDEX machine_grants_grantee_role_idx ON machine_grants (grantee_role_id) WHERE grantee_role_id IS NOT NULL;
CREATE INDEX machine_grants_expires_idx ON machine_grants (expires_at) WHERE expires_at IS NOT NULL;

-- Monotonic feed of access reductions. Relay and daemons read it by seq.
CREATE TABLE machine_revocations (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    grant_id    uuid,
    kind        text NOT NULL CHECK (kind IN ('grant', 'device_key', 'user_disabled', 'machine_removed')),
    subject_id  uuid,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_revocations_machine_seq_idx ON machine_revocations (machine_id, seq);
CREATE INDEX machine_revocations_created_idx ON machine_revocations (created_at);

CREATE TABLE machine_access_requests (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id         uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    requester_user_id  uuid NOT NULL,
    device_key_id      uuid NOT NULL REFERENCES user_device_keys (id) ON DELETE RESTRICT,
    permissions        text[] NOT NULL CHECK (cardinality(permissions) > 0 AND permissions <@ ARRAY['VIEW', 'FORWARD', 'SSH']::text[]),
    ssh_accounts       text[] NOT NULL DEFAULT '{}',
    -- NULL means permanent. Requests offer 1 h, 4 h (default), 1 day, 7 days or permanent.
    duration_sec       integer CHECK (duration_sec IS NULL OR duration_sec > 0),
    reason             text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 280),
    status             text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED')),
    expires_at         timestamptz NOT NULL,
    decided_by_id      uuid,
    decided_at         timestamptz,
    grant_id           uuid REFERENCES machine_grants (id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'PENDING') = (decided_at IS NULL)),
    CHECK (status <> 'APPROVED' OR grant_id IS NOT NULL)
);
CREATE INDEX machine_access_requests_pending_idx ON machine_access_requests (expires_at) WHERE status = 'PENDING';
CREATE INDEX machine_access_requests_requester_idx ON machine_access_requests (requester_user_id, created_at DESC);
CREATE INDEX machine_access_requests_machine_idx ON machine_access_requests (machine_id, created_at DESC);

ALTER TABLE machine_grants
    ADD CONSTRAINT machine_grants_request_fk FOREIGN KEY (request_id) REFERENCES machine_access_requests (id) ON DELETE SET NULL;

-- Pending enrollment (10 minutes). Only the hash of the device code is stored.
CREATE TABLE machine_enrollments (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL,
    code_hash           text NOT NULL UNIQUE CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    public_key          bytea NOT NULL CHECK (octet_length(public_key) = 32),
    name                text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    kind                text NOT NULL CHECK (kind IN ('PERSONAL', 'LAB')),
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    machine_id          uuid REFERENCES machines (id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX machine_enrollments_expires_idx ON machine_enrollments (expires_at);

-- Shared-server accounts created by hsulabd, mirrored from its local ledger.
CREATE TABLE machine_local_accounts (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    username    text NOT NULL CHECK (username ~ '^[a-z_][a-z0-9_-]{0,31}$'),
    for_user_id uuid NOT NULL,
    created_at  timestamptz NOT NULL,
    removed_at  timestamptz,
    UNIQUE (machine_id, username)
);

-- Portal-certificate SSH CA. The private key is sealed; only the active row signs.
CREATE TABLE ssh_ca_keys (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key          text NOT NULL,
    sealed_private_key  bytea NOT NULL,
    active              boolean NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ssh_ca_keys_one_active_idx ON ssh_ca_keys (active) WHERE active;

-- Mirror of Portal's directory stream (users, roles, state). Written only by the directory client.
CREATE TABLE directory_users (
    id          uuid PRIMARY KEY,
    username    text NOT NULL,
    email       text,
    name        text,
    picture     text,
    status      text NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED')),
    role_ids    uuid[] NOT NULL DEFAULT '{}',
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE directory_roles (
    id    uuid PRIMARY KEY,
    name  text NOT NULL
);

-- Revoked Portal sessions (sid) from the directory stream; checked on every request.
CREATE TABLE directory_revoked_sessions (
    sid         text PRIMARY KEY CHECK (char_length(sid) BETWEEN 1 AND 128),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX directory_revoked_sessions_exp_idx ON directory_revoked_sessions (expires_at);

-- Singleton describing the last applied directory snapshot or delta.
CREATE TABLE directory_state (
    id          smallint PRIMARY KEY CHECK (id = 1),
    generation  bigint NOT NULL CHECK (generation >= 0),
    digest      text NOT NULL,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

-- Machine-attached Portal routes mirrored from the directory stream (machineRoutes).
CREATE TABLE directory_machine_routes (
    route_id    uuid PRIMARY KEY,
    machine_id  uuid NOT NULL,
    host        text NOT NULL,
    service     text NOT NULL,
    mode        text NOT NULL CHECK (mode IN ('AUTO', 'DIRECT', 'TUNNEL')),
    lease       text CHECK (lease IS NULL OR lease = 'TEMPORARY'),
    revision    bigint NOT NULL CHECK (revision >= 0)
);
CREATE INDEX directory_machine_routes_machine_idx ON directory_machine_routes (machine_id);

-- Join tokens for bulk lab enrollment. Only the hash of the secret is stored.
CREATE TABLE join_tokens (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issued_by_user_id       uuid NOT NULL,
    signed_by_device_key_id uuid NOT NULL REFERENCES user_device_keys (id) ON DELETE RESTRICT,
    token_hash              text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    kind                    text NOT NULL CHECK (kind = 'LAB'),
    max_uses                integer NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    uses                    integer NOT NULL DEFAULT 0,
    document                bytea NOT NULL,
    signature               bytea NOT NULL,
    expires_at              timestamptz NOT NULL,
    revoked_at              timestamptz,
    created_at              timestamptz NOT NULL DEFAULT now(),
    CHECK (uses >= 0 AND uses <= max_uses)
);
CREATE INDEX join_tokens_expires_idx ON join_tokens (expires_at);

-- Audit trail. Kept 30 days; the hourly job deletes by occurred_at.
CREATE TABLE audit_events (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at     timestamptz NOT NULL DEFAULT now(),
    actor_user_id   uuid,
    machine_id      uuid,
    action          text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 64),
    subject         text,
    detail          jsonb,
    CHECK (detail IS NULL OR jsonb_typeof(detail) = 'object')
);
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at);
CREATE INDEX audit_events_machine_idx ON audit_events (machine_id, occurred_at DESC) WHERE machine_id IS NOT NULL;
CREATE INDEX audit_events_actor_idx ON audit_events (actor_user_id, occurred_at DESC) WHERE actor_user_id IS NOT NULL;

-- +goose Down
DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS join_tokens;
DROP TABLE IF EXISTS directory_machine_routes;
DROP TABLE IF EXISTS directory_state;
DROP TABLE IF EXISTS directory_revoked_sessions;
DROP TABLE IF EXISTS directory_roles;
DROP TABLE IF EXISTS directory_users;
DROP TABLE IF EXISTS ssh_ca_keys;
DROP TABLE IF EXISTS machine_local_accounts;
DROP TABLE IF EXISTS machine_enrollments;
ALTER TABLE machine_grants DROP CONSTRAINT IF EXISTS machine_grants_request_fk;
DROP TABLE IF EXISTS machine_access_requests;
DROP TABLE IF EXISTS machine_revocations;
DROP TABLE IF EXISTS machine_grants;
DROP TABLE IF EXISTS machine_services;
DROP TABLE IF EXISTS user_device_keys;
DROP TABLE IF EXISTS machines;
