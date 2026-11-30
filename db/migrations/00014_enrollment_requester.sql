-- +goose Up
-- What a method A enrollment says about the machine that asks (PROTOCOL.md 12.1a, requester by-code):
-- the hostname and OS the machine reports, and the source address the server observed (after the
-- X-Forwarded-For rule for trusted proxies). Stored at creation and shown on the by-code preview.
ALTER TABLE machine_enrollments
    ADD COLUMN requester_hostname text CHECK (requester_hostname IS NULL OR char_length(requester_hostname) BETWEEN 1 AND 253),
    ADD COLUMN requester_os       text CHECK (requester_os IS NULL OR char_length(requester_os) BETWEEN 1 AND 64),
    ADD COLUMN requester_ip       text CHECK (requester_ip IS NULL OR char_length(requester_ip) BETWEEN 1 AND 45);

-- +goose Down
ALTER TABLE machine_enrollments
    DROP COLUMN IF EXISTS requester_ip,
    DROP COLUMN IF EXISTS requester_os,
    DROP COLUMN IF EXISTS requester_hostname;
