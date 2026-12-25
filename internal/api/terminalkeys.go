package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Web terminal keys (PROTOCOL.md 12.8). A browser tab registers the hsulab.terminal-key/1 document that a Passkey of
// the caller's chain, or a session key of this sign-in within its 10-minute window, signed for one machine. Connect
// checks it as an extra gate and feeds it to the relay; the target daemon verifies the same document again from the
// requester proof, so Connect is never the trust.

// TerminalKeysPerHour bounds terminal-key registrations per user (12.8). Every terminal tab registers one, so normal
// use (many tabs, reconnects, several machines) must never reach it (owner rule 2026-12-08: only sign-in, mail and push
// are strict); it only stops a runaway client.
const TerminalKeysPerHour = 600

// registerTerminalKey handles POST /terminal-keys {envelope}.
func (s *Server) registerTerminalKey(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if p.SID == "" {
		s.fail(w, unprocessable("session_required", "the access token has no sign-in session (sid)"))
		return
	}
	if !present(body.Envelope) {
		s.fail(w, unprocessable(policy.CodeTerminalKeyInvalid, "envelope is required"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Envelope)
	if err != nil {
		s.fail(w, unprocessable(policy.CodeTerminalKeyInvalid, err.Error()))
		return
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		s.fail(w, unprocessable("payload_encoding", "payload is not base64url"))
		return
	}
	doc, _, _, err := policy.ParseTerminalKey(raw)
	if err != nil {
		s.fail(w, rejectPolicy(err))
		return
	}
	if doc.UserID != p.UserID.String() {
		s.fail(w, unprocessable(policy.CodeTerminalKeyInvalid, "the terminal key names another user"))
		return
	}
	now := s.now()
	if !recentIssuedAt(doc.IssuedAt.Time, now) {
		s.fail(w, unprocessable("issued_at_not_recent", "the terminal key's issuedAt is more than 5 minutes old or more than 30 seconds ahead of the clock"))
		return
	}
	machineID, err := uuid.Parse(doc.MachineID)
	if err != nil {
		s.fail(w, notFound())
		return
	}
	canonical, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ctx := r.Context()
	if _, _, err := s.sshLoginFor(ctx, s.st.Queries(), p, machineID, ""); err != nil {
		s.fail(w, err)
		return
	}
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		key, err := s.verifyTerminalKey(ctx, q, p, env, now)
		if err != nil {
			return err
		}
		if err := key.CanOpen(now); err != nil {
			return rejectPolicy(err)
		}
		count, err := q.CountTerminalKeysSince(ctx, db.CountTerminalKeysSinceParams{UserID: p.UserID, Since: pgTimestamp(now.Add(-time.Hour))})
		if err != nil {
			return internalErr(err)
		}
		if count >= TerminalKeysPerHour {
			return &problemError{status: http.StatusTooManyRequests, code: "terminal_key_limit", title: "Too many terminals opened in the last hour"}
		}
		openUntil := key.IssuedAt.Add(policy.TerminalOpenWindow)
		if openUntil.After(key.ExpiresAt) {
			openUntil = key.ExpiresAt
		}
		row, err := q.InsertTerminalKey(ctx, db.InsertTerminalKeyParams{
			UserID: p.UserID, MachineID: machineID, KeyID: key.Key.ID, PublicKey: key.Key.Public, NoiseKey: key.NoiseKey,
			Label: doc.Label, Sid: p.SID, SignerKeyID: key.SignerKeyID, Document: canonical,
			IssuedAt: pgTimestamp(key.IssuedAt), OpenUntil: pgTimestamp(openUntil), ExpiresAt: pgTimestamp(key.ExpiresAt),
		})
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("terminal_key_duplicate", "this terminal key is already registered")
			}
			return internalErr(err)
		}
		if _, err := store.AppendFeed(ctx, q, "terminal_key", &machineID, internalfeed.TerminalKeyItem(row)); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, &machineID, "terminal_key.created", row.ID.String(), map[string]any{"keyId": row.KeyID}); err != nil {
			return err
		}
		out = map[string]any{
			"id": row.ID.String(), "keyId": row.KeyID, "machineId": machineID.String(),
			"openUntil": row.OpenUntil.Time.UTC(), "expiresAt": row.ExpiresAt.Time.UTC(),
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// verifyTerminalKey checks the document's signer against the caller's chain as Connect stores it: a Passkey that is
// an active member (or the implicit root of a chain that holds only it, 12.3.4), or a live session key of this
// sign-in, whose stored delegation travels with it. The chain lock is held.
func (s *Server) verifyTerminalKey(ctx context.Context, q *db.Queries, p principal, env policy.Envelope, now time.Time) (policy.TerminalKey, error) {
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		return policy.TerminalKey{}, internalErr(err)
	}
	if len(rows) == 0 {
		return policy.TerminalKey{}, unprocessable("passkey_not_in_chain", "your account has no device chain yet; confirm with your Passkey first")
	}
	chain, err := s.chainOf(ctx, rows, p.UserID.String())
	if err != nil {
		return policy.TerminalKey{}, err
	}
	if len(env.Signatures) != 1 {
		return policy.TerminalKey{}, unprocessable(policy.CodeTerminalKeyInvalid, "a terminal key has exactly one signature")
	}
	var delegation *policy.Envelope
	if env.Signatures[0].Type == policy.KeyTypeP256 {
		k, err := q.GetLiveSessionKeyByKeyID(ctx, db.GetLiveSessionKeyByKeyIDParams{UserID: p.UserID, KeyID: env.Signatures[0].KeyID})
		if err != nil {
			if noRows(err) {
				return policy.TerminalKey{}, unprocessable("session_key_unknown", "the browser key is not registered to you, or it was revoked")
			}
			return policy.TerminalKey{}, internalErr(err)
		}
		if k.Sid != p.SID {
			return policy.TerminalKey{}, unprocessable("session_key_other_session", "the browser key belongs to another sign-in")
		}
		d, err := policy.DecodeEnvelope(k.Delegation)
		if err != nil {
			return policy.TerminalKey{}, internalErr(err)
		}
		delegation = &d
	}
	key, err := s.policyVerifier().VerifyTerminalKey(env, chain, delegation, now)
	if err != nil {
		return policy.TerminalKey{}, rejectPolicy(err)
	}
	passkey := key.SignerKeyID
	if key.DelegationKeyID != "" {
		passkey = key.DelegationKeyID
	}
	if _, live := devicechain.LiveSigner(rows, passkey); !live {
		return policy.TerminalKey{}, unprocessable("passkey_not_in_chain", "the Passkey that signed was revoked")
	}
	return key, nil
}

// revokeTerminalKey handles DELETE /terminal-keys/{keyId}: the tab closed. It is idempotent, so a tab that closes
// twice, or after the key ended, still gets 204.
func (s *Server) revokeTerminalKey(w http.ResponseWriter, r *http.Request, p principal) {
	keyID := r.PathValue("keyId")
	if !strings.HasPrefix(keyID, "sha256:") || len(keyID) != len("sha256:")+64 {
		s.fail(w, notFound())
		return
	}
	ctx := r.Context()
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		revoked, err := sessionkeys.RevokeTerminal(ctx, q, p.UserID, keyID)
		if err != nil {
			return internalErr(err)
		}
		if !revoked {
			return nil
		}
		return s.audit(ctx, q, p.UserID, nil, "terminal_key.closed", keyID, nil)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
