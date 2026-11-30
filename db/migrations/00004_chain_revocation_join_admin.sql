-- +goose Up
-- S0b follow-ups (PROTOCOL.md 12.1): chainSeq-ordered device revocation, grant provenance for
-- revocation previews, join-token enrollments, and directory admin status for join-token signers.

-- Chain length at revocation. Links signed by the key below this position stay valid (Q15).
ALTER TABLE user_device_keys ADD COLUMN revoked_at_chain_seq integer CHECK (revoked_at_chain_seq >= 0);
-- Key ID of the policy signer that introduced the grant (first version that contained it).
ALTER TABLE machine_grants ADD COLUMN introduced_by_key_id text CHECK (introduced_by_key_id ~ '^sha256:[0-9a-f]{64}$');
-- A LAB enrollment redeemed through a join token pins that token's signer set.
ALTER TABLE machine_enrollments ADD COLUMN join_token_id uuid REFERENCES join_tokens (id) ON DELETE SET NULL;
-- Administrator status of a directory user, required for join-token signers.
ALTER TABLE directory_users ADD COLUMN admin boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE directory_users DROP COLUMN IF EXISTS admin;
ALTER TABLE machine_enrollments DROP COLUMN IF EXISTS join_token_id;
ALTER TABLE machine_grants DROP COLUMN IF EXISTS introduced_by_key_id;
ALTER TABLE user_device_keys DROP COLUMN IF EXISTS revoked_at_chain_seq;
