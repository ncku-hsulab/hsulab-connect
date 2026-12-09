-- +goose Up
-- A roster version that needs more administrator signatures than one (RequiredRosterSigners) waits here until the
-- threshold is met. One pending version at a time: a new one replaces it (its administrators are notified). It expires
-- seven days after it was created. Acceptance deletes it.
CREATE TABLE admin_roster_pending (
    id          smallint PRIMARY KEY CHECK (id = 1),
    version     bigint NOT NULL CHECK (version >= 1),
    envelope    bytea NOT NULL,
    created_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS admin_roster_pending;
