package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/chainentry"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Login-bound browser signing (PROTOCOL.md 12.3). A browser registers the hsulab.session-key/1 delegation its
// sign-in Passkey signed. Connect verifies the Passkey's signature itself and never trusts a key Portal vouches for.
// Machines verify the delegation again from the chain proof, so Connect's checks are an extra gate, not the trust.

// sessionIssuedWindow is how old a delegation's or a terminal key's issuedAt may be, measured on Connect's clock
// (issued_at_not_recent). Documents with a session-key signature have the shorter sessionSignedMaxAge.
const sessionIssuedWindow = 5 * time.Minute

// issuedAtFutureSkew is how far ahead of Connect's clock issuedAt may be. A future issuedAt would move the 10-minute
// open window of a terminal key past now, so the window is never longer than HighRiskWindow plus this skew
// (PROTOCOL.md 12.8, registration clock).
const issuedAtFutureSkew = 30 * time.Second

// sessionKeyJSON is the wire shape of a SessionKey (GET /device-keys sessionKeys[]).
func sessionKeyJSON(k db.SessionKey, sid string) map[string]any {
	return map[string]any{
		"id": k.ID.String(), "keyId": k.KeyID, "label": k.Label,
		"issuedAt": k.IssuedAt.Time.UTC(), "expiresAt": k.ExpiresAt.Time.UTC(),
		"lastUsedAt": timeOrNil(k.LastUsedAt), "current": k.Sid == sid,
	}
}

// listSessionKeys returns the caller's live, unexpired session keys for GET /device-keys.
func (s *Server) listSessionKeys(ctx context.Context, p principal) ([]map[string]any, error) {
	keys, err := s.st.Queries().ListSessionKeysForUser(ctx, db.ListSessionKeysForUserParams{UserID: p.UserID, Now: pgTimestamp(s.now())})
	if err != nil {
		return nil, internalErr(err)
	}
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, sessionKeyJSON(k, p.SID))
	}
	return out, nil
}

// recentIssuedAt reports whether t is at most sessionIssuedWindow before now and at most issuedAtFutureSkew after it.
func recentIssuedAt(t, now time.Time) bool {
	d := now.Sub(t)
	return d <= sessionIssuedWindow && d >= -issuedAtFutureSkew
}

// sessionSignedMaxAge bounds the issuedAt of a document signed with a browser session key (H5). The high-risk window
// (PROTOCOL.md 12.3.3) is measured from issuedAt, so a backdated issuedAt would stretch a session-key window; two
// minutes is the most that the round trip to the browser needs.
const sessionSignedMaxAge = 2 * time.Minute

// recentSessionIssuedAt is recentIssuedAt with sessionSignedMaxAge for documents that carry a session-key signature.
func recentSessionIssuedAt(t, now time.Time) bool {
	d := now.Sub(t)
	return d <= sessionSignedMaxAge && d >= -issuedAtFutureSkew
}

// registerSessionKey handles POST /session-keys {delegation, passkeyRoot?}. The delegation must be signed by a Passkey
// that is an active member of the caller's chain. On an empty chain, a registered Passkey of the caller roots the chain
// with it: the body then names that Passkey (passkeyRoot, as for POST /device-keys), because Connect keeps only key IDs
// of Portal's passkeys and the implicit root needs the COSE_Key and the credential ID.
func (s *Server) registerSessionKey(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Delegation  json.RawMessage  `json:"delegation"`
		PasskeyRoot *passkeyRootBody `json:"passkeyRoot"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if p.SID == "" {
		s.fail(w, unprocessable("session_required", "the access token has no sign-in session (sid)"))
		return
	}
	if !present(body.Delegation) {
		s.fail(w, unprocessable("session_key_invalid", "delegation is required"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Delegation)
	if err != nil {
		s.fail(w, unprocessable("session_key_invalid", err.Error()))
		return
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		s.fail(w, unprocessable("payload_encoding", "payload is not base64url"))
		return
	}
	doc, key, err := policy.ParseSessionKey(raw)
	if err != nil {
		s.fail(w, rejectPolicy(err))
		return
	}
	if len(env.Signatures) != 1 || env.Signatures[0].Type != policy.KeyTypeWebAuthn {
		s.fail(w, unprocessable("session_key_invalid", "a session key is delegated by exactly one Passkey"))
		return
	}
	now := s.now()
	if !recentIssuedAt(doc.IssuedAt.Time, now) {
		s.fail(w, unprocessable("issued_at_not_recent", "the delegation's issuedAt is more than 5 minutes old or more than 30 seconds ahead of the clock"))
		return
	}
	delegator := env.Signatures[0].KeyID
	canonical, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		var grant policy.SessionGrant
		if len(rows) == 0 {
			if grant, err = s.rootChainWithDelegation(ctx, q, p, body.PasskeyRoot, env, delegator, doc.Label); err != nil {
				return err
			}
		} else {
			passkeys, err := s.delegatingPasskeys(ctx, rows, p.UserID.String())
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(passkeys, func(k policy.PinnedKey) bool { return k.ID == delegator }) {
				return unprocessable("passkey_not_in_chain", "the Passkey that signed is not an active member of your chain")
			}
			if _, grant, err = s.policyVerifier().VerifyDelegation(env, passkeys, now); err != nil {
				return rejectPolicy(err)
			}
		}
		row, err := s.storeSessionKey(ctx, q, p, key, doc, grant, canonical)
		if err != nil {
			return err
		}
		if err := s.audit(ctx, q, p.UserID, nil, "session_key.registered", row.ID.String(), nil); err != nil {
			return err
		}
		out = map[string]any{
			"id": row.ID.String(), "keyId": row.KeyID, "label": row.Label,
			"issuedAt": row.IssuedAt.Time.UTC(), "expiresAt": row.ExpiresAt.Time.UTC(),
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// delegatingPasskeys returns the Passkeys of a live chain that may delegate: its active passkey members, or the
// implicit passkey root of a chain that holds only that root (PROTOCOL.md 12.3.4: the delegation completes it).
func (s *Server) delegatingPasskeys(ctx context.Context, rows []db.UserDeviceKey, userID string) ([]policy.PinnedKey, error) {
	chain, err := s.chainOf(ctx, rows, userID)
	if err != nil {
		return nil, err
	}
	var out []policy.PinnedKey
	for _, k := range chain.Keys {
		if k.Type == policy.KeyTypeWebAuthn {
			out = append(out, k)
		}
	}
	if chain.HasPendingRoot() && !rows[0].RevokedAt.Valid && rows[0].Kind == "PASSKEY" {
		root, err := policy.NewWebAuthnKey(rows[0].PublicKey)
		if err != nil {
			return nil, internalErr(err)
		}
		out = append(out, root)
	}
	return out, nil
}

// rootChainWithDelegation stores the implicit passkey root of an empty chain when that registered Passkey signed the
// delegation (PROTOCOL.md 12.3.4), and queues connect.chain_created (method passkey). The chain lock is held.
func (s *Server) rootChainWithDelegation(ctx context.Context, q *db.Queries, p principal, root *passkeyRootBody, env policy.Envelope, delegator, label string) (policy.SessionGrant, error) {
	if !p.HasPasskey {
		return policy.SessionGrant{}, unprocessable("passkey_not_registered", "this account has no passkey")
	}
	if root == nil {
		return policy.SessionGrant{}, unprocessable("passkey_root_required", "the chain is empty: name the Passkey that signed (passkeyRoot)")
	}
	cid, pub, err := decodePasskeyRoot(*root)
	if err != nil {
		return policy.SessionGrant{}, err
	}
	if err := requirePasskeyRegistered(p, pub); err != nil {
		return policy.SessionGrant{}, err
	}
	if policy.KeyIDFor(pub) != delegator {
		return policy.SessionGrant{}, unprocessable("session_key_invalid", "passkeyRoot is not the Passkey that signed the delegation")
	}
	passkey, err := policy.NewWebAuthnKey(pub)
	if err != nil {
		return policy.SessionGrant{}, rejectPolicy(err)
	}
	_, grant, err := s.policyVerifier().VerifyDelegation(env, []policy.PinnedKey{passkey}, s.now())
	if err != nil {
		return policy.SessionGrant{}, rejectPolicy(err)
	}
	rootEnv, err := policy.PasskeyRootDescriptor(p.UserID.String(), cid, pub)
	if err != nil {
		return policy.SessionGrant{}, rejectPolicy(err)
	}
	if _, _, err := policy.NewDeviceChain(p.UserID.String()).AcceptLink(rootEnv, s.policyVerifier()); err != nil {
		return policy.SessionGrant{}, rejectPolicy(err)
	}
	rootRaw, err := chainentry.Entry(rootEnv)
	if err != nil {
		return policy.SessionGrant{}, internalErr(err)
	}
	row, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: p.UserID, Kind: "PASSKEY", PublicKey: pub, CredentialID: cid, Label: passkeyRootLabel,
		ChainSeq: 0, LinkEnvelope: rootRaw,
	})
	if err != nil {
		if isUniqueViolation(err) {
			return policy.SessionGrant{}, conflict("device_key_duplicate", "this passkey is already in a chain")
		}
		return policy.SessionGrant{}, internalErr(err)
	}
	if err := s.recordKeyAdded(ctx, q, p.UserID, row); err != nil {
		return policy.SessionGrant{}, err
	}
	if err := s.recordChainCreated(ctx, q, p.UserID, row, "passkey", label); err != nil {
		return policy.SessionGrant{}, err
	}
	return grant, nil
}

// storeSessionKey inserts the key, or replaces the delegation of the caller's live key with the same key ID (a re-bind).
// A key that was revoked stays revoked: machines hold it in their revoked device keys.
func (s *Server) storeSessionKey(ctx context.Context, q *db.Queries, p principal, key policy.PinnedKey, doc policy.SessionKeyDoc, grant policy.SessionGrant, delegation []byte) (db.SessionKey, error) {
	existing, err := q.GetLiveSessionKeyByKeyID(ctx, db.GetLiveSessionKeyByKeyIDParams{UserID: p.UserID, KeyID: key.ID})
	switch {
	case err == nil:
		row, err := q.RebindSessionKey(ctx, db.RebindSessionKeyParams{
			ID: existing.ID, Label: doc.Label, Sid: p.SID, PasskeyKeyID: grant.PasskeyKeyID, Delegation: delegation,
			IssuedAt: pgTimestamp(grant.IssuedAt), ExpiresAt: pgTimestamp(grant.ExpiresAt),
		})
		if err != nil {
			return db.SessionKey{}, internalErr(err)
		}
		return row, nil
	case !noRows(err):
		return db.SessionKey{}, internalErr(err)
	}
	revoked, err := q.SessionKeyWasRevoked(ctx, db.SessionKeyWasRevokedParams{UserID: p.UserID, KeyID: key.ID})
	if err != nil {
		return db.SessionKey{}, internalErr(err)
	}
	if revoked {
		return db.SessionKey{}, conflict("session_key_revoked", "this browser key was revoked; sign in again")
	}
	row, err := q.InsertSessionKey(ctx, db.InsertSessionKeyParams{
		UserID: p.UserID, KeyID: key.ID, PublicKey: key.Public, Label: doc.Label, Sid: p.SID,
		PasskeyKeyID: grant.PasskeyKeyID, Delegation: delegation,
		IssuedAt: pgTimestamp(grant.IssuedAt), ExpiresAt: pgTimestamp(grant.ExpiresAt),
	})
	if err != nil {
		if isUniqueViolation(err) {
			return db.SessionKey{}, conflict("session_key_duplicate", "this key is being registered by another request")
		}
		return db.SessionKey{}, internalErr(err)
	}
	return row, nil
}

// revokeSessionKey handles POST /session-keys/{id}/revoke. Revocation reduces access, so no signature is needed.
func (s *Server) revokeSessionKey(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		k, err := q.GetSessionKey(ctx, id)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		if k.UserID != p.UserID {
			return notFound()
		}
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		revoked, err := q.RevokeSessionKey(ctx, db.RevokeSessionKeyParams{ID: id, Reason: pgtype.Text{String: "user", Valid: true}})
		if err != nil {
			if noRows(err) {
				return conflict("session_key_revoked", "the key is already revoked")
			}
			return internalErr(err)
		}
		if err := sessionkeys.FeedRevocations(ctx, q, []db.SessionKey{revoked}); err != nil {
			return internalErr(err)
		}
		if err := sessionkeys.RevokeTerminalsBySigner(ctx, q, p.UserID, []string{revoked.KeyID}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "session_key.revoked", id.String(), map[string]any{"reason": "user"}); err != nil {
			return err
		}
		out = map[string]any{"id": id.String(), "keyId": revoked.KeyID, "revokedAt": timeOrNil(revoked.RevokedAt)}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// sessionSigners are the session keys that signed an accepted upload, with what the notice reports.
type sessionSigners struct {
	keys    []db.SessionKey
	payload []byte
}

// checkSessionSignatures applies Connect's rules to every p256 signature of an upload (PROTOCOL.md 12.3.9): the key
// is a live, unexpired session key of the caller registered under the token's sid, and the document's issuedAt is
// within 5 minutes of Connect's clock. A key of another sign-in of the caller is accepted only for a signature that
// sign-in made for one of this sign-in's signing requests (approval on another device, 12.3.6). The verifier then
// checks the delegation and the signature themselves.
func (s *Server) checkSessionSignatures(ctx context.Context, q *db.Queries, p principal, env policy.Envelope) (sessionSigners, error) {
	var out sessionSigners
	now := s.now()
	for _, sig := range env.Signatures {
		if sig.Type != policy.KeyTypeP256 {
			continue
		}
		if out.payload == nil {
			payload, err := policy.DecodeBase64URL(env.Payload)
			if err != nil {
				return sessionSigners{}, unprocessable("payload_encoding", "payload is not base64url")
			}
			out.payload = payload
		}
		k, err := q.GetLiveSessionKeyByKeyID(ctx, db.GetLiveSessionKeyByKeyIDParams{UserID: p.UserID, KeyID: sig.KeyID})
		if err != nil {
			if noRows(err) {
				return sessionSigners{}, unprocessable("session_key_unknown", "the browser key is not registered to you, or it was revoked")
			}
			return sessionSigners{}, internalErr(err)
		}
		if !now.Before(k.ExpiresAt.Time) {
			return sessionSigners{}, unprocessable(policy.CodeSessionKeyExpired, "the browser key expired; sign in again")
		}
		if k.Sid != p.SID {
			_, err := pending.FindSigned(ctx, q, p.UserID, p.SID, out.payload, sig.KeyID, sig.Signature)
			if err != nil {
				if noRows(err) {
					return sessionSigners{}, unprocessable("session_key_other_session", "the browser key belongs to another sign-in")
				}
				return sessionSigners{}, internalErr(err)
			}
		}
		out.keys = append(out.keys, k)
	}
	if len(out.keys) == 0 {
		return out, nil
	}
	issued, ok := documentIssuedAt(out.payload)
	if !ok || !recentSessionIssuedAt(issued, now) {
		return sessionSigners{}, unprocessable("issued_at_not_recent", "a document signed in the browser must be issued at most 2 minutes ago and at most 30 seconds ahead of the clock")
	}
	return out, nil
}

// documentIssuedAt reads the top-level issuedAt of a signed document.
func documentIssuedAt(payload []byte) (time.Time, bool) {
	var head struct {
		IssuedAt *policy.Timestamp `json:"issuedAt"`
	}
	if err := json.Unmarshal(payload, &head); err != nil || head.IssuedAt == nil || head.IssuedAt.IsZero() {
		return time.Time{}, false
	}
	return head.IssuedAt.Time, true
}

// documentKindOf returns the type of a signed document ("" when it has none).
func documentKindOf(payload []byte) string {
	var head struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(payload, &head) != nil {
		return ""
	}
	return head.Type
}

// recordSessionSigned marks the session keys of an accepted upload as used and queues connect.session_signed to the
// signer (PROTOCOL.md 12.3.5, "every signature still notifies"). It runs in the transaction that stores the upload.
func (s *Server) recordSessionSigned(ctx context.Context, q *db.Queries, p principal, signers sessionSigners, machineID *uuid.UUID, highRisk bool) error {
	if len(signers.keys) == 0 {
		return nil
	}
	now := s.now()
	for _, k := range signers.keys {
		if err := q.TouchSessionKey(ctx, db.TouchSessionKeyParams{ID: k.ID, UsedAt: pgTimestamp(now)}); err != nil {
			return internalErr(err)
		}
	}
	data := map[string]any{
		"deviceLabel": signers.keys[0].Label, "documentKind": documentKindOf(signers.payload), "highRisk": highRisk,
	}
	if machineID != nil {
		if name := notifybridge.MachineName(ctx, q, *machineID); name != "" {
			data["machineName"] = name
		}
	}
	if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicSessionSigned + ":" + policy.HashBase64URL(signers.payload),
		Topic:     notifybridge.TopicSessionSigned,
		Recipient: p.UserID.String(),
		Data:      data,
	}); err != nil {
		return internalErr(err)
	}
	return nil
}
