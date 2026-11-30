-- +goose Up
-- T-B1 (PROTOCOL.md 12.1a, U1-U4 follow-ups and "Access view for client daemons"):
-- access reductions, route health reported by daemons, and the Portal directory proof that the
-- relay serves to daemons on request.

ALTER TABLE feed_items DROP CONSTRAINT feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view', 'reduction'));

-- Owner-initiated access reductions (no signature). Active while cleared_at is NULL. A reduction is
-- cleared once a policy version issued after server_time has been accepted.
CREATE TABLE machine_reductions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id     uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    kind           text NOT NULL CHECK (kind IN ('disable_ssh', 'disable_portal_cert', 'remove_service', 'unpublish_route', 'disable_admins', 'disable_shared_server', 'remove_grantee_account')),
    target         text NOT NULL DEFAULT '' CHECK (char_length(target) <= 256),
    actor_user_id  uuid NOT NULL,
    server_time    timestamptz NOT NULL DEFAULT now(),
    feed_seq       bigint NOT NULL,
    cleared_at     timestamptz,
    CHECK (cleared_at IS NULL OR cleared_at >= server_time)
);
CREATE INDEX machine_reductions_active_idx ON machine_reductions (machine_id) WHERE cleared_at IS NULL;

-- Route health as last reported by the daemon (route_state). Replaced as a whole on every report.
CREATE TABLE machine_route_state (
    machine_id  uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    route_id    uuid NOT NULL,
    health      text NOT NULL CHECK (health IN ('UNSPECIFIED', 'OK', 'SERVICE_DOWN', 'PORT_NOT_LISTENING')),
    reported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (machine_id, route_id)
);

-- The last Portal P1 envelope connect-api verified, and the P2 key set it was verified with. One row.
CREATE TABLE directory_proof (
    id          smallint PRIMARY KEY CHECK (id = 1),
    body        text NOT NULL,
    signature   text NOT NULL,
    kid         text NOT NULL CHECK (kid ~ '^sha256:[0-9a-f]{64}$'),
    jwks        text NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS directory_proof;
DROP TABLE IF EXISTS machine_route_state;
DROP TABLE IF EXISTS machine_reductions;
ALTER TABLE feed_items DROP CONSTRAINT IF EXISTS feed_items_kind_check;
ALTER TABLE feed_items ADD CONSTRAINT feed_items_kind_check CHECK (kind IN ('machine_key', 'user_chain', 'policy', 'revocation', 'command', 'route_attach', 'route_detach', 'grant_notice', 'machine_renamed', 'access_view'));
