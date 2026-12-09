package store_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestMigration00041MovesPendingRows checks that migration 00041 moves the rows of the four request tables into
// pending_decisions and that each kind reads back the same through its view.
func TestMigration00041MovesPendingRows(t *testing.T) {
	st, finish := storetest.OpenAt(t, 40)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	machine := storetest.SeedMachine(t, st, "m1")
	user, signer := uuid.New(), uuid.New()
	key := uuid.New()
	exec(`INSERT INTO user_device_keys (id, user_id, kind, public_key, label, chain_seq) VALUES ($1, $2, 'CLI', $3, 'k', 0)`,
		key, user, make([]byte, 32))

	reqID, grantID := uuid.New(), uuid.New()
	exec(`INSERT INTO machine_grants (id, machine_id, grantee_user_id, permissions, policy_version, request_id)
	      VALUES ($1, $2, $3, ARRAY['SSH'], 1, NULL)`, grantID, machine, user)
	exec(`INSERT INTO machine_access_requests (id, machine_id, requester_user_id, device_key_id, permissions, ssh_accounts,
	      duration_sec, reason, status, expires_at, decided_by_id, decided_at, grant_id)
	      VALUES ($1, $2, $3, $4, ARRAY['SSH'], ARRAY['alice'], 3600, 'why', 'APPROVED', now() + interval '1 hour', $5, now(), $6)`,
		reqID, machine, user, key, signer, grantID)
	exec(`UPDATE machine_grants SET request_id = $1 WHERE id = $2`, reqID, grantID)
	exec(`INSERT INTO action_tokens (jti, request_id, recipient_user_id, action, expires_at)
	      VALUES ('0123456789abcdef0123', $1, $2, 'deny', now() + interval '1 hour')`, reqID, signer)

	signID := uuid.New()
	payload := []byte(`{"type":"hsulab.policy/1","long":"` + string(bytes.Repeat([]byte("x"), 100)) + `"}`)
	exec(`INSERT INTO signing_requests (id, user_id, requester_sid, device_label, payload, document_kind, status, signature, decided_at, expires_at)
	      VALUES ($1, $2, 'sid-1', 'Safari', $3, 'policy', 'SIGNED', '{"keyId":"k","signature":"s"}', now(), now() + interval '5 minutes')`,
		signID, user, payload)
	exec(`INSERT INTO device_link_requests (code, user_id, public_key, noise_key, label, expires_at)
	      VALUES ('ABCDEFGH', $1, $2, $3, 'laptop', now() + interval '10 minutes')`, user, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	confID := uuid.New()
	exec(`INSERT INTO machine_account_confirmations (id, machine_id, user_id, grant_id, account, status, result_code, result_at, expires_at)
	      VALUES ($1, $2, $3, 'owner', 'alice', 'failed', 'exists', now(), now() + interval '2 minutes')`, confID, machine, user)

	finish()
	q := st.Queries()

	row, err := pending.Get(ctx, q, pending.KindAccessRequest, reqID)
	if err != nil {
		t.Fatal(err)
	}
	ar, err := pending.AccessRequestOf(row)
	if err != nil || ar.Status != "APPROVED" || ar.DeviceKeyID != key || ar.GrantID.UUID != grantID || ar.DurationSec.Int32 != 3600 ||
		len(ar.SSHAccounts) != 1 || ar.Reason != "why" || ar.DecidedByID.UUID != signer {
		t.Fatalf("access request: %+v %v", ar, err)
	}
	var tokens int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM action_tokens WHERE request_id = $1`, reqID).Scan(&tokens); err != nil || tokens != 1 {
		t.Fatalf("action token kept: %d %v", tokens, err)
	}

	signed, err := pending.FindSigned(ctx, q, user, "sid-1", payload, "k", "s")
	if err != nil || signed.ID != signID || signed.Status != pending.SigningStatusSigned || !bytes.Equal(signed.Payload, payload) {
		t.Fatalf("signing request: %+v %v", signed, err)
	}

	// 00041 moved the device link; 00045 then removes links with an 8-character code (device-link codes are now 10
	// characters, PROTOCOL.md 12.24).
	var links int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM pending_decisions WHERE kind = 'device_link'`).Scan(&links); err != nil || links != 0 {
		t.Fatalf("old device links left: %d %v", links, err)
	}

	row, err = q.GetPendingDecision(ctx, db.GetPendingDecisionParams{Kind: pending.KindAccountConfirmation, ID: confID})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := pending.AccountConfirmationOf(row)
	if err != nil || conf.Status != "failed" || conf.ResultCode.String != "exists" || conf.Account != "alice" {
		t.Fatalf("confirmation: %+v %v", conf, err)
	}
}
