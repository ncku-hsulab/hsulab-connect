-- name: UpsertPortalKeyPin :execrows
-- Zero rows means the stored pin is newer than this one (a rollback), so nothing changes.
INSERT INTO machine_portal_key_pins (machine_id, issued_at, document, uploaded_by_user_id, updated_at)
VALUES (@machine_id, @issued_at, @document, @uploaded_by_user_id, now())
ON CONFLICT (machine_id) DO UPDATE
SET issued_at = EXCLUDED.issued_at, document = EXCLUDED.document,
    uploaded_by_user_id = EXCLUDED.uploaded_by_user_id, updated_at = now()
WHERE machine_portal_key_pins.issued_at <= EXCLUDED.issued_at;
