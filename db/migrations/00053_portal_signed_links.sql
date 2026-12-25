-- +goose Up
-- Portal may add a member's Passkey to the member's chain (PROTOCOL.md 12.36). Its key is not a chain entry, so such a
-- row has a signature and no signer. Every other entry after the root still names its signer.
ALTER TABLE user_device_keys DROP CONSTRAINT user_device_keys_check;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_signer CHECK (
    CASE WHEN chain_seq = 0 THEN signed_by_id IS NULL
         WHEN kind = 'PASSKEY' THEN signature IS NOT NULL
         ELSE signed_by_id IS NOT NULL
    END
);

-- +goose Down
-- This fails while a chain holds a link that Portal signed: removing the link would break the chain.
ALTER TABLE user_device_keys DROP CONSTRAINT user_device_keys_signer;
ALTER TABLE user_device_keys ADD CONSTRAINT user_device_keys_check CHECK ((chain_seq = 0) = (signed_by_id IS NULL));
