-- +goose Up
-- Device-link codes use the enrollment code format: 10 characters without look-alikes (PROTOCOL.md 12.24). Device links
-- live 10 minutes; the old 8-character rows are removed with their history.
DELETE FROM pending_decisions WHERE kind = 'device_link' AND code !~ '^[A-HJ-KM-NP-Z2-9]{10}$';
ALTER TABLE pending_decisions DROP CONSTRAINT pending_decisions_code_check;
ALTER TABLE pending_decisions ADD CONSTRAINT pending_decisions_code_check CHECK (code ~ '^[A-HJ-KM-NP-Z2-9]{10}$');

-- +goose Down
DELETE FROM pending_decisions WHERE kind = 'device_link';
ALTER TABLE pending_decisions DROP CONSTRAINT pending_decisions_code_check;
ALTER TABLE pending_decisions ADD CONSTRAINT pending_decisions_code_check CHECK (code ~ '^[A-HJ-NP-Z2-9]{8}$');
