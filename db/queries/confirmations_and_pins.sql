-- name: InsertAccountConfirmation :exec
INSERT INTO machine_account_confirmations (id, machine_id, user_id, grant_id, account, status, expires_at)
VALUES (@id, @machine_id, @user_id, @grant_id, @account, @status, @expires_at);

-- name: ApproveAccountConfirmation :execrows
-- The person approves a pending confirmation within its two minutes. Zero rows: not pending, not theirs, or expired.
UPDATE machine_account_confirmations
SET status = 'approved'
WHERE machine_id = @machine_id AND id = @id AND user_id = @user_id AND status = 'pending' AND expires_at > now();

-- name: GetAccountConfirmation :one
SELECT * FROM machine_account_confirmations WHERE machine_id = @machine_id AND id = @id;

-- name: SetAccountConfirmationResult :execrows
-- Only an approved (relayed) confirmation takes a result.
UPDATE machine_account_confirmations
SET status = @status, result_code = @result_code, result_at = now()
WHERE machine_id = @machine_id AND id = @id AND status = 'approved';

-- name: UpsertPortalKeyPin :execrows
-- Zero rows means the stored pin is newer than this one (a rollback), so nothing changes.
INSERT INTO machine_portal_key_pins (machine_id, issued_at, document, uploaded_by_user_id, updated_at)
VALUES (@machine_id, @issued_at, @document, @uploaded_by_user_id, now())
ON CONFLICT (machine_id) DO UPDATE
SET issued_at = EXCLUDED.issued_at, document = EXCLUDED.document,
    uploaded_by_user_id = EXCLUDED.uploaded_by_user_id, updated_at = now()
WHERE machine_portal_key_pins.issued_at <= EXCLUDED.issued_at;
