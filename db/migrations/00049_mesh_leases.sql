-- +goose Up
-- Retired leases keep their host number. Names and owners may change independently.
CREATE TABLE mesh_leases (
    host_number integer GENERATED ALWAYS AS IDENTITY (START WITH 256 MAXVALUE 65534 NO CYCLE) PRIMARY KEY,
    machine_id uuid UNIQUE REFERENCES machines(id) ON DELETE SET NULL,
    CHECK (host_number BETWEEN 256 AND 65534)
);

-- Deterministic assignment for machines already enrolled before this migration.
INSERT INTO mesh_leases (machine_id)
SELECT id FROM machines WHERE disabled_at IS NULL ORDER BY id;

-- +goose Down
DROP TABLE mesh_leases;
