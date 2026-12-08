-- +goose Up
-- A browser terminal key ends when its owner loses the SSH rights it relies on (PROTOCOL.md 12.8): a demotion from
-- Portal administrator, or a revoked SSH grant. The reason is rights_reduced.
ALTER TABLE terminal_keys DROP CONSTRAINT terminal_keys_revoke_reason_check;
ALTER TABLE terminal_keys ADD CONSTRAINT terminal_keys_revoke_reason_check
    CHECK (revoke_reason IN ('closed', 'signed_out', 'signer_revoked', 'user_disabled', 'rights_reduced'));

-- +goose Down
UPDATE terminal_keys SET revoke_reason = 'user_disabled' WHERE revoke_reason = 'rights_reduced';
ALTER TABLE terminal_keys DROP CONSTRAINT terminal_keys_revoke_reason_check;
ALTER TABLE terminal_keys ADD CONSTRAINT terminal_keys_revoke_reason_check
    CHECK (revoke_reason IN ('closed', 'signed_out', 'signer_revoked', 'user_disabled'));
