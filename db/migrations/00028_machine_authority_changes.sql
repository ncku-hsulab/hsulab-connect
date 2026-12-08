-- +goose Up
-- Change of authority (PROTOCOL.md 12.1b, handover). A machine has at most one open change. The offer is the canonical
-- machine-policy document the target reviews (no acceptance inside). final_doc is the same document with the target's
-- acceptance embedded; for a lab target it is the offer itself. Connect stores these and never signs them: a current
-- signer signs final_doc and submits it through the policy path.
CREATE TABLE machine_authority_changes (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    machine_id         uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    proposer_user_id   uuid NOT NULL,
    target_kind        text NOT NULL CHECK (target_kind IN ('user', 'lab')),
    target_user_id     uuid,
    previous_owner     text NOT NULL CHECK (previous_owner IN ('keep', 'remove')),
    status             text NOT NULL CHECK (status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE', 'APPLIED', 'DECLINED', 'CANCELED')),
    prev_version       bigint NOT NULL CHECK (prev_version >= 0),
    prev_hash          text NOT NULL CHECK (char_length(prev_hash) BETWEEN 1 AND 200),
    offer              bytea NOT NULL,
    offer_hash         text NOT NULL CHECK (char_length(offer_hash) BETWEEN 1 AND 200),
    final_doc          bytea,
    acceptance         bytea,
    applied_version    bigint,
    decided_by_user_id uuid,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    decided_at         timestamptz,
    CHECK ((target_kind = 'user') = (target_user_id IS NOT NULL)),
    CHECK (status <> 'PENDING_SIGNATURE' OR final_doc IS NOT NULL),
    CHECK (status <> 'PENDING_SIGNATURE' OR target_kind = 'lab' OR acceptance IS NOT NULL),
    CHECK ((status = 'APPLIED') = (applied_version IS NOT NULL)),
    CHECK ((status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE')) = (decided_at IS NULL))
);
CREATE UNIQUE INDEX machine_authority_changes_open_idx ON machine_authority_changes (machine_id)
    WHERE status IN ('PENDING_ACCEPTANCE', 'PENDING_SIGNATURE');
CREATE INDEX machine_authority_changes_offered_idx ON machine_authority_changes (target_user_id)
    WHERE status = 'PENDING_ACCEPTANCE';
CREATE INDEX machine_authority_changes_machine_idx ON machine_authority_changes (machine_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS machine_authority_changes;
