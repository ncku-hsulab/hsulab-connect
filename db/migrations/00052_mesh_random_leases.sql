-- +goose Up
-- Host numbers are drawn at random by the allocator and never end in .0 or .255.
-- Every existing lease moves once; the owner signs the new address with the next policy.
ALTER TABLE mesh_leases ALTER COLUMN host_number DROP IDENTITY;

-- +goose StatementBegin
DO $$
DECLARE
    lease record;
    raw bytea;
    n integer;
BEGIN
    FOR lease IN SELECT machine_id FROM mesh_leases WHERE machine_id IS NOT NULL ORDER BY machine_id LOOP
        LOOP
            raw := uuid_send(gen_random_uuid());
            n := get_byte(raw, 0) * 256 + get_byte(raw, 1);
            EXIT WHEN n BETWEEN 256 AND 65534 AND (n & 255) NOT IN (0, 255)
                AND NOT EXISTS (SELECT 1 FROM mesh_leases WHERE host_number = n);
        END LOOP;
        UPDATE mesh_leases SET host_number = n WHERE machine_id = lease.machine_id;
    END LOOP;
END $$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE mesh_leases ALTER COLUMN host_number ADD GENERATED ALWAYS AS IDENTITY (START WITH 256 MAXVALUE 65534 NO CYCLE);
SELECT setval(pg_get_serial_sequence('mesh_leases', 'host_number'), GREATEST(256, (SELECT COALESCE(max(host_number), 256) FROM mesh_leases)));
