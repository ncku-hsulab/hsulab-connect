-- +goose Up
-- Machine removal with local accounts (dashboard update pass, PROTOCOL.md 12.1a, 2026-11-30).
--
-- A machine whose account removal is still queued when it is deleted (「等機器上線後一併刪除帳號」) keeps a
-- tombstone: the machine's name-less identity (ID, public key, Noise key) so the relay still admits its daemon
-- and the queued removal reaches it. Grants, routes, policy and services are removed with the machine row; the
-- tombstone carries nothing else. It is dropped when the removal reports a result, when the removal expires,
-- or when its window ends (up to 24 h).
--
-- Account-removal rows no longer cascade from the machine row, so a queued removal survives the machine delete.
CREATE TABLE machine_tombstones (
    machine_id    uuid PRIMARY KEY,
    owner_user_id uuid NOT NULL,
    public_key    bytea NOT NULL CHECK (octet_length(public_key) = 32),
    noise_key     bytea CHECK (noise_key IS NULL OR octet_length(noise_key) = 32),
    removal_id    uuid NOT NULL REFERENCES machine_account_removals (removal_id) ON DELETE CASCADE,
    expires_at    timestamptz NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE machine_account_removals DROP CONSTRAINT IF EXISTS machine_account_removals_machine_id_fkey;

-- +goose Down
DELETE FROM machine_tombstones;
DROP TABLE IF EXISTS machine_tombstones;
ALTER TABLE machine_account_removals
    ADD CONSTRAINT machine_account_removals_machine_id_fkey FOREIGN KEY (machine_id) REFERENCES machines (id) ON DELETE CASCADE;
